"""PPT (Microsoft PowerPoint 97-2003) 텍스트 추출.

``PowerPoint Document`` 스트림은 중첩된 레코드 트리다::

    recVerInstance(2)  하위 4비트 recVer — 0xF 면 컨테이너
    recType(2)
    recLen(4)
    데이터 recLen 바이트  (컨테이너면 다시 레코드들)

본문은 잎 노드인 텍스트 아톰에 들어 있다. 컨테이너를 재귀로 훑으며 아톰을
모으면 슬라이드 배치나 마스터 구조를 해석하지 않고도 본문 전체를 얻는다.

**발표자 노트를 반드시 포함한다.** 사내 발표자료의 노트란에 참석자 명단과
연락처가 그대로 남아 있는 경우가 잦고, 슬라이드 본문만 읽으면 이를 놓친다.
"""
from __future__ import annotations

import re
import struct
from typing import Iterator

from ko_pii.io_._ole import find_stream, open_ole, read_stream

_HEADER_SIZE = 8
#: recVer 가 이 값이면 데이터가 다시 레코드들이다.
_CONTAINER_VER = 0xF

# ── 텍스트를 담는 아톰 ───────────────────────────────────────────
_TEXT_CHARS_ATOM = 0x0FA0   # UTF-16LE
_TEXT_BYTES_ATOM = 0x0FA8   # 코드포인트 하위 바이트만 (< 0x100)
_CSTRING = 0x0FBA           # UTF-16LE — 노트·문서 제목 등
_TEXT_HEADER_ATOM = 0x0F9F

#: 암호화된 프레젠테이션의 표식.
_CRYPT_SESSION_10 = 0x2F14

#: 중첩 폭 상한 — 손상된 파일이 무한 재귀로 끌고 가지 않도록.
_MAX_DEPTH = 32

#: PowerPoint 가 내부적으로 심는 버전 마커(``___PPT9`` 등). 본문이 아니다.
#: 실제 파일을 넣어 보고서야 드러난 잡음이라 여기서 걸러낸다.
_INTERNAL_MARKER = re.compile(r"^_{2,}PPT\d+$")

#: PowerPoint 본문 제어문자. 0x0D 문단 끝, 0x0B 세로탭, 0x0A 일부 생성기의
#: 줄바꿈, 0x00 자리표시자. 줄바꿈 셋은 **살려야** 한다 — 지우면
#: "성명 김진호" 와 "주민등록번호 ..." 가 한 줄로 붙어 이름이 사라진다.
_CONTROL_MAP = {0x0A: "\n", 0x0B: "\n", 0x0D: "\n", 0x00: ""}


def _walk(data: bytes, depth: int = 0) -> Iterator[tuple[int, bytes]]:
    """레코드를 깊이 우선으로 산출. 손상 구간에서는 조용히 멈춘다."""
    if depth > _MAX_DEPTH:
        return
    offset = 0
    limit = len(data)
    while offset + _HEADER_SIZE <= limit:
        ver_instance, rec_type, rec_len = struct.unpack_from("<HHI", data, offset)
        offset += _HEADER_SIZE
        if rec_len > limit - offset:
            # 길이가 남은 바이트를 넘는다 — 잘렸거나 패딩이다.
            break
        body = data[offset:offset + rec_len]
        offset += rec_len
        if rec_type == 0 and rec_len == 0:
            break
        if (ver_instance & 0x000F) == _CONTAINER_VER:
            yield from _walk(body, depth + 1)
        else:
            yield rec_type, body


def _decode(rec_type: int, body: bytes) -> str:
    if rec_type == _TEXT_BYTES_ATOM:
        # 각 바이트가 UTF-16 코드포인트의 하위 바이트 → latin-1 과 동일
        return body.decode("latin-1", errors="replace")
    return body.decode("utf-16-le", errors="replace")


def _clean(text: str) -> str:
    out = []
    for ch in text:
        code = ord(ch)
        if code in _CONTROL_MAP:
            out.append(_CONTROL_MAP[code])
        elif code < 0x20 and code not in (0x09,):
            # 나머지 제어 문자는 *지우지 않고* 공백으로 바꾼다. 삭제하면 양옆
            # 값이 융합돼 둘 다 미탐이 된다 (예: 이름 + 주민등록번호).
            out.append(" ")
        else:
            out.append(ch)
    return "".join(out)


def read_text(path: str) -> str:
    """``.ppt`` 의 슬라이드 본문과 발표자 노트."""
    ole = open_ole(path)
    try:
        name = find_stream(ole, ("PowerPoint Document", "PP97_DUOS", "PP40"))
        if name is None:
            raise ValueError("PowerPoint Document 스트림이 없습니다")
        data = read_stream(ole, name)
    finally:
        ole.close()

    parts: list[str] = []
    for rec_type, body in _walk(data):
        if rec_type == _CRYPT_SESSION_10:
            raise ValueError("presentation is encrypted or password protected")
        if rec_type in (_TEXT_CHARS_ATOM, _TEXT_BYTES_ATOM, _CSTRING):
            text = _clean(_decode(rec_type, body))
            stripped = text.strip()
            if stripped and not _INTERNAL_MARKER.match(stripped):
                parts.append(text)
        elif rec_type == _TEXT_HEADER_ATOM:
            continue
    return "\n".join(parts)
