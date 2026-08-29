"""명세대로 조립하는 ``.xls``(BIFF8) 픽스처.

핵심은 SST 가 CONTINUE 로 쪼개지고 문자열 하나가 경계를 넘어가는 상황을
실제로 만들어 보는 것이다. 그 경로가 깨지면 한글 시트의 이름·주소 열이
통째로 사라진다.
"""
from __future__ import annotations

import struct

from _cfb import write_cfb

BOF, EOF, CONTINUE = 0x0809, 0x000A, 0x003C
SST, LABELSST, LABEL = 0x00FC, 0x00FD, 0x0204
NUMBER, RK, BOUNDSHEET, FILEPASS = 0x0203, 0x027E, 0x0085, 0x002F


def rec(rec_type: int, body: bytes) -> bytes:
    return struct.pack("<HH", rec_type, len(body)) + body


def unicode_string(text: str, *, force_high: bool = False) -> bytes:
    """XLUnicodeString — ASCII 는 8비트, 그 외는 UTF-16LE."""
    high = force_high or any(ord(c) > 0xFF for c in text)
    grbit = 0x01 if high else 0x00
    body = text.encode("utf-16-le") if high else text.encode("latin-1")
    return struct.pack("<HB", len(text), grbit) + body


def sst_records(strings: list[str], *, split_at: int | None = None) -> list[bytes]:
    """SST(+CONTINUE) 레코드들.

    ``split_at`` 바이트 위치에서 강제로 CONTINUE 로 쪼갠다. 문자열 중간이면
    이어지는 조각 앞에 grbit 바이트를 다시 넣는다 — 실제 Excel 이 하는 방식.
    """
    header = struct.pack("<II", len(strings), len(strings))
    blob = bytearray(header)
    # 문자열별 (본문 시작 오프셋, 고바이트 여부) 를 기록해 분할 시 활용
    spans: list[tuple[int, bool]] = []
    for text in strings:
        encoded = unicode_string(text)
        high = bool(encoded[2] & 0x01)
        spans.append((len(blob) + 3, high))
        blob += encoded

    if split_at is None:
        return [rec(SST, bytes(blob))]

    first, rest = bytes(blob[:split_at]), bytes(blob[split_at:])
    # 분할 지점이 어떤 문자열 본문 안이면 grbit 을 다시 붙인다.
    grbit = None
    for start, high in spans:
        if start <= split_at:
            grbit = 0x01 if high else 0x00
    if grbit is not None:
        rest = bytes([grbit]) + rest
    return [rec(SST, first), rec(CONTINUE, rest)]


def build_xls(
    path: str,
    *,
    sheets: list[str],
    shared: list[str],
    label_indexes: list[int],
    numbers: list[float] | None = None,
    inline_labels: list[str] | None = None,
    split_sst_at: int | None = None,
    encrypted: bool = False,
    stream_name: str = "Workbook",
) -> str:
    body = bytearray()
    body += rec(BOF, struct.pack("<HHHHHHHH", 0x0600, 0x0005, 0, 0, 0, 0, 0, 0)[:16])
    if encrypted:
        body += rec(FILEPASS, b"\x00" * 6)
    for name in sheets:
        body += rec(BOUNDSHEET, struct.pack("<IH", 0, 0)[:6] + unicode_string(name))
    for chunk in sst_records(shared, split_at=split_sst_at):
        body += chunk
    for row, index in enumerate(label_indexes):
        body += rec(LABELSST, struct.pack("<HHHI", row, 0, 0, index))
    for row, text in enumerate(inline_labels or []):
        body += rec(LABEL, struct.pack("<HHH", row, 1, 0) + unicode_string(text))
    for row, value in enumerate(numbers or []):
        body += rec(NUMBER, struct.pack("<HHHd", row, 2, 0, value))
    body += rec(EOF, b"")
    return write_cfb(path, {stream_name: bytes(body)})
