"""로컬에 저장된 메일 (.eml / .msg) 텍스트 추출.

PC 에 떨어져 있는 메일 파일은 개인정보 점검에서 놓치기 쉬운 축이다. 본문뿐
아니라 **수신자 목록과 첨부파일** 에 명부가 들어 있는 경우가 많아, 헤더와
첨부까지 함께 본다.

``.eml``  표준 MIME — stdlib ``email``
``.msg``  Outlook 전용 OLE 컨테이너 — ``__substg1.0_<태그><타입>`` 스트림
"""
from __future__ import annotations

import email
import email.policy
import os
import tempfile
from email.message import Message
from typing import Iterator

from ko_pii.io_._ole import entries_with_prefix, open_ole, read_stream

#: 본문에 함께 실을 헤더. 수신자 목록 자체가 개인정보다.
_HEADERS = ("From", "To", "Cc", "Bcc", "Subject", "Date", "Reply-To")

#: 첨부에서 다시 검사할 확장자. 중첩 메일은 한 단계까지만.
_ATTACHMENT_EXTENSIONS = frozenset({
    ".txt", ".csv", ".tsv", ".hwp", ".hwpx",
    ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm",
    ".ppt", ".pptx", ".pptm", ".pdf", ".json", ".xml",
})

#: MSG 속성 태그 (MS-OXPROPS). 하위 4자리는 값 타입.
_MSG_PROPERTIES = {
    "0037": "제목",
    "0C1A": "보낸사람",
    "0C1F": "보낸사람주소",
    "0E04": "받는사람",
    "0E03": "참조",
    "0E1D": "제목(정규화)",
    "1000": "본문",
    "007D": "헤더",
    "3703": "첨부확장자",
    "3704": "첨부파일명",
    "3707": "첨부파일명(긴)",
}
#: 값 타입 접미사 — 001F 는 UTF-16LE, 001E 는 8비트 문자열.
_TYPE_UNICODE = "001F"
_TYPE_STRING = "001E"
_TYPE_BINARY = "0102"


def _attachment_text(filename: str, payload: bytes) -> str:
    from ko_pii.io_ import read_text as dispatch

    ext = os.path.splitext(filename)[1].lower()
    if ext not in _ATTACHMENT_EXTENSIONS or not payload:
        return ""
    with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tmp:
        tmp.write(payload)
        temp_path = tmp.name
    try:
        return dispatch(temp_path)
    except Exception as exc:
        # 첨부 하나를 못 읽었다고 메일 전체를 포기하지 않되, 사실은 남긴다.
        return f"[첨부 열람 실패: {filename} ({type(exc).__name__})]"
    finally:
        try:
            os.unlink(temp_path)
        except OSError:
            pass


def _payload_bytes(part: Message) -> bytes:
    """디코드된 본문 바이트. multipart 이거나 없으면 빈 바이트열.

    ``get_payload(decode=True)`` 는 파트 종류에 따라 bytes 도, 하위 Message 도
    돌려준다. 여기서 좁혀두지 않으면 호출부마다 같은 분기를 반복해야 한다.
    """
    payload = part.get_payload(decode=True)
    return payload if isinstance(payload, bytes) else b""


def _decode_payload(part: Message) -> str:
    raw = _payload_bytes(part)
    if not raw:
        return ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return raw.decode(charset, errors="replace")
    except LookupError:
        return raw.decode("utf-8", errors="replace")


def _walk_eml(message: Message) -> Iterator[str]:
    for header in _HEADERS:
        value = message.get(header)
        if value:
            yield f"{header}: {value}"

    for part in message.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        content_type = part.get_content_type()
        if filename:
            yield f"[첨부] {filename}"
            text = _attachment_text(filename, _payload_bytes(part))
            if text.strip():
                yield text
            continue
        if content_type == "text/plain":
            body = _decode_payload(part)
            if body:
                yield body
        elif content_type == "text/html":
            body = _decode_payload(part)
            if body:
                yield _strip_html(body)


def _strip_html(html: str) -> str:
    """태그를 걷어낸다. HTML 본문만 있는 메일이 흔하다."""
    import re

    without_script = re.sub(
        r"<(script|style)[^>]*>.*?</\1>", " ", html, flags=re.S | re.I
    )
    text = re.sub(r"<[^>]+>", " ", without_script)
    text = (text.replace("&nbsp;", " ").replace("&amp;", "&")
                .replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"'))
    return re.sub(r"[ \t]+", " ", text)


def read_eml(path: str) -> str:
    with open(path, "rb") as f:
        message = email.message_from_binary_file(f, policy=email.policy.default)
    return "\n".join(part for part in _walk_eml(message) if part)


def read_msg(path: str) -> str:
    """Outlook ``.msg`` — 속성 스트림을 훑어 본문·수신자·첨부를 모은다."""
    ole = open_ole(path)
    try:
        parts: list[str] = []
        for name in entries_with_prefix(ole, "__substg1.0_"):
            tag = name[len("__substg1.0_"):]
            if len(tag) < 8:
                continue
            prop, value_type = tag[:4].upper(), tag[4:8].upper()
            label = _MSG_PROPERTIES.get(prop)
            if label is None:
                continue
            raw = read_stream(ole, name)
            if value_type == _TYPE_UNICODE:
                text = raw.decode("utf-16-le", errors="replace")
            elif value_type == _TYPE_STRING:
                text = raw.decode("cp949", errors="replace")
            else:
                continue
            if text.strip():
                parts.append(f"{label}: {text}" if label != "본문" else text)

        parts.extend(_msg_attachments(ole))
    finally:
        ole.close()
    return "\n".join(parts)


def _msg_attachments(ole: object) -> list[str]:
    """``__attach_version1.0_#...`` 스토리지 안의 첨부."""
    out: list[str] = []
    listdir = getattr(ole, "listdir", None)
    if listdir is None:  # pragma: no cover - 방어적
        return out

    storages: dict[str, dict[str, list[str]]] = {}
    for parts in listdir(streams=True, storages=False):
        if len(parts) >= 2 and parts[0].startswith("__attach_version1.0_"):
            storages.setdefault(parts[0], {})[parts[-1]] = list(parts)

    for streams in storages.values():
        filename = ""
        payload = b""
        for leaf, full in streams.items():
            if not leaf.startswith("__substg1.0_"):
                continue
            tag = leaf[len("__substg1.0_"):].upper()
            prop, value_type = tag[:4], tag[4:8]
            raw = read_stream(ole, "/".join(full))
            if prop in ("3704", "3707") and value_type == _TYPE_UNICODE:
                filename = raw.decode("utf-16-le", errors="replace").strip("\x00")
            elif prop in ("3704", "3707") and value_type == _TYPE_STRING:
                filename = raw.decode("cp949", errors="replace").strip("\x00")
            elif prop == "3701" and value_type == _TYPE_BINARY:
                payload = raw
        if filename:
            out.append(f"[첨부] {filename}")
            text = _attachment_text(filename, payload)
            if text.strip():
                out.append(text)
    return out


def read_text(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    return read_msg(path) if ext == ".msg" else read_eml(path)
