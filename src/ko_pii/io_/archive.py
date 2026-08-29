"""압축 파일 안의 문서까지 검사.

압축 파일을 건너뛰면 "정리한다고 zip 으로 묶어둔" 명부가 통째로 빠진다.
반대로 무제한으로 풀면 압축 폭탄 하나가 점검을 멈춰 세운다. 그래서
**한 단계만** 풀고, 개수·크기·압축률에 상한을 둔다.

상한을 넘긴 압축 파일은 조용히 넘어가지 않고 예외로 알린다 — 스캐너가
열람불가로 집계해야 점검 범위를 설명할 수 있다.

지원
----
``.zip`` ``.egg`` ``.jar`` ``.war``  stdlib ``zipfile``
``.alz``                            헤더 해석 + store/deflate (국내 사용 다수)
``.7z`` ``.rar``                    미지원 — ``parser_missing`` 으로 명시 집계
"""
from __future__ import annotations

import os
import struct
import tempfile
import zipfile
import zlib
from dataclasses import dataclass

#: 한 압축 파일에서 검사할 멤버 수 상한.
MAX_MEMBERS = 256
#: 멤버 하나의 해제 후 크기 상한.
MAX_MEMBER_BYTES = 32 * 1024 * 1024
#: 전체 해제량 상한.
MAX_TOTAL_BYTES = 128 * 1024 * 1024
#: 압축률 상한 — 이보다 크면 폭탄으로 본다.
MAX_RATIO = 200.0

ZIP_EXTENSIONS = frozenset({".zip", ".egg", ".jar", ".war"})
UNSUPPORTED_EXTENSIONS = frozenset({".7z", ".rar", ".gz", ".bz2", ".xz", ".tar"})

#: 압축 안에서 다시 검사할 확장자. 중첩 압축은 풀지 않는다(한 단계 원칙).
_INNER_EXTENSIONS = frozenset({
    ".txt", ".md", ".log", ".csv", ".tsv",
    ".hwp", ".hwpx",
    ".doc", ".docx", ".docm", ".dotx",
    ".xls", ".xlsx", ".xlsm", ".xltx",
    ".ppt", ".pptx", ".pptm", ".potx",
    ".pdf", ".json", ".xml", ".sql", ".eml", ".msg",
})


class ArchiveLimitExceeded(ValueError):
    """상한 초과. 스캐너가 열람불가로 집계하도록 예외로 알린다."""


@dataclass
class _Budget:
    members: int = MAX_MEMBERS
    total_bytes: int = MAX_TOTAL_BYTES

    def take(self, size: int) -> None:
        self.members -= 1
        self.total_bytes -= size
        if self.members < 0:
            raise ArchiveLimitExceeded(
                f"압축 파일 멤버가 {MAX_MEMBERS}개를 넘습니다"
            )
        if self.total_bytes < 0:
            raise ArchiveLimitExceeded(
                f"압축 해제량이 {MAX_TOTAL_BYTES // (1024 * 1024)}MB 를 넘습니다"
            )


def _is_unsafe_name(name: str) -> bool:
    """경로 탈출 시도. 임시 디렉토리 밖으로 쓰지 못하게 막는다."""
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or ".." in normalized.split("/"):
        return True
    return bool(os.path.splitdrive(normalized)[0])


def _member_text(name: str, data: bytes) -> str:
    """멤버 하나를 dispatcher 로 넘겨 텍스트화. 실패는 표시만 남긴다."""
    from ko_pii.io_ import read_text as dispatch

    ext = os.path.splitext(name)[1].lower()
    if ext not in _INNER_EXTENSIONS:
        return ""
    with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tmp:
        tmp.write(data)
        temp_path = tmp.name
    try:
        return dispatch(temp_path)
    except Exception as exc:
        # 압축 안의 문서 하나가 깨졌다고 압축 전체를 포기하지 않는다.
        # 다만 읽지 못했다는 사실은 본문에 남겨 담당자가 알 수 있게 한다.
        return f"[압축 내부 파일 열람 실패: {name} ({type(exc).__name__})]"
    finally:
        try:
            os.unlink(temp_path)
        except OSError:
            pass


def _read_zip(path: str) -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []
    budget = _Budget()
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            if info.is_dir() or _is_unsafe_name(info.filename):
                continue
            if info.file_size > MAX_MEMBER_BYTES:
                raise ArchiveLimitExceeded(
                    f"압축 내부 파일이 너무 큽니다: {info.filename}"
                )
            if info.compress_size > 0:
                ratio = info.file_size / info.compress_size
                if ratio > MAX_RATIO:
                    raise ArchiveLimitExceeded(
                        f"압축률이 비정상적으로 높습니다 ({ratio:.0f}배)"
                    )
            budget.take(info.file_size)
            try:
                out.append((info.filename, zf.read(info)))
            except (RuntimeError, zipfile.BadZipFile) as exc:
                # RuntimeError 는 암호가 걸린 멤버에서 난다.
                if "password" in str(exc).lower() or "encrypted" in str(exc).lower():
                    raise ValueError(
                        f"archive member is encrypted: {info.filename}"
                    ) from exc
                raise
    return out


# ── ALZ ──────────────────────────────────────────────────────────
# ESTsoft 알집 포맷. 공개 명세가 없어 역공학된 구조를 따른다.
_ALZ_SIGNATURE = b"ALZ\x01"
_ALZ_FILE_HEADER = b"\x42\x4C\x5A\x01"   # "BLZ\x01"
_ALZ_END = b"\x43\x4C\x5A\x01"           # "CLZ\x01"
_ALZ_STORE, _ALZ_DEFLATE = 0, 2


def _read_alz(path: str) -> list[tuple[str, bytes]]:
    """ALZ 를 최선 해석. store/deflate 만 다루고 그 외는 알린다."""
    with open(path, "rb") as f:
        data = f.read()
    if not data.startswith(_ALZ_SIGNATURE):
        raise ValueError("ALZ 시그니처가 아닙니다")

    out: list[tuple[str, bytes]] = []
    budget = _Budget()
    offset = 8  # 시그니처(4) + 예약(4)
    while offset + 4 <= len(data):
        if data[offset:offset + 4] == _ALZ_END:
            break
        if data[offset:offset + 4] != _ALZ_FILE_HEADER:
            break
        offset += 4
        if offset + 11 > len(data):
            break
        name_len, attr, _ts, desc = struct.unpack_from("<HBIB", data, offset)
        offset += 8
        # desc 상위 4비트가 크기 필드의 바이트 폭을 나타낸다.
        size_width = desc >> 4
        if size_width not in (1, 2, 4, 8):
            raise ValueError("ALZ 크기 필드 형식을 해석할 수 없습니다")
        if offset + 5 + size_width * 2 > len(data):
            break
        method = data[offset]
        offset += 2  # 압축 방식(1) + 비트플래그(1)
        offset += 4  # CRC
        packed = int.from_bytes(data[offset:offset + size_width], "little")
        offset += size_width
        unpacked = int.from_bytes(data[offset:offset + size_width], "little")
        offset += size_width
        name = data[offset:offset + name_len].rstrip(b"\x00").decode(
            "cp949", errors="replace"
        )
        offset += name_len
        payload = data[offset:offset + packed]
        offset += packed

        if attr & 0x10 or not name or _is_unsafe_name(name):
            continue
        if unpacked > MAX_MEMBER_BYTES:
            raise ArchiveLimitExceeded(f"압축 내부 파일이 너무 큽니다: {name}")
        if packed and unpacked / packed > MAX_RATIO:
            raise ArchiveLimitExceeded("압축률이 비정상적으로 높습니다")
        budget.take(unpacked)

        if method == _ALZ_STORE:
            out.append((name, payload))
        elif method == _ALZ_DEFLATE:
            try:
                out.append((name, zlib.decompress(payload, -zlib.MAX_WBITS)))
            except zlib.error as exc:
                raise ValueError(
                    f"ALZ 내부 파일을 풀지 못했습니다: {type(exc).__name__}"
                ) from exc
        else:
            raise ValueError(
                f"지원하지 않는 ALZ 압축 방식입니다 (method={method})"
            )
    return out


def read_text(path: str) -> str:
    """압축 파일 안 문서들의 텍스트를 이어붙여 반환."""
    ext = os.path.splitext(path)[1].lower()
    if ext in UNSUPPORTED_EXTENSIONS:
        # ImportError 로 올려야 스캐너가 parser_missing 으로 집계한다.
        raise ImportError(
            f"{ext} 압축 포맷은 지원하지 않습니다. 담당자 수동 확인이 필요합니다."
        )

    if ext == ".alz":
        members = _read_alz(path)
    else:
        try:
            members = _read_zip(path)
        except zipfile.BadZipFile as exc:
            raise ValueError(f"압축 파일이 손상되었습니다: {type(exc).__name__}") from exc

    parts: list[str] = []
    for name, data in members:
        text = _member_text(name, data)
        if text.strip():
            parts.append(f"[압축 내부] {name}\n{text}")
    return "\n\n".join(parts)
