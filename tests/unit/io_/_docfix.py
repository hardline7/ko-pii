"""명세대로 조립하는 ``.doc`` 픽스처.

파서가 조각표를 제대로 타는지 확인하려면 압축 조각과 UTF-16 조각이 섞이고,
조각 순서가 파일 배치 순서와 다른 문서가 필요하다. 그런 파일을 구할 수
없으니 MS-DOC 명세대로 만든다.
"""
from __future__ import annotations

import struct

from _cfb import write_cfb

WIDENT = 0xA5EC
FC_CLX_OFFSET = 0x01A2
FC_COMPRESSED = 0x40000000
TEXT_BASE = 0x0800          # 본문을 놓을 시작 오프셋


def _fib(*, flags: int, ccp_text: int, fc_clx: int, lcb_clx: int) -> bytearray:
    fib = bytearray(TEXT_BASE)
    struct.pack_into("<H", fib, 0, WIDENT)
    struct.pack_into("<H", fib, 2, 193)          # nFib — Word 97
    struct.pack_into("<H", fib, 0x000A, flags)
    struct.pack_into("<H", fib, 0x0020, 0x000E)  # csw
    struct.pack_into("<H", fib, 0x003E, 0x0016)  # cslw
    struct.pack_into("<I", fib, 0x004C, ccp_text)
    struct.pack_into("<I", fib, FC_CLX_OFFSET, fc_clx)
    struct.pack_into("<I", fib, FC_CLX_OFFSET + 4, lcb_clx)
    return fib


def _plcpcd(pieces: list[tuple[int, int, bool]]) -> bytes:
    """``[(문자수, 파일오프셋, 압축여부)]`` → PlcPcd 바이트열."""
    cps = [0]
    for chars, _fc, _comp in pieces:
        cps.append(cps[-1] + chars)
    out = b"".join(struct.pack("<i", cp) for cp in cps)
    for _chars, fc, compressed in pieces:
        raw = (fc * 2) | FC_COMPRESSED if compressed else fc
        out += struct.pack("<HIH", 0, raw, 0)
    return out


def _clx(plcpcd: bytes, *, with_prc: bool = True) -> bytes:
    """Prc(선택) + Pcdt. 실제 문서는 대부분 Prc 가 앞에 온다."""
    prefix = b""
    if with_prc:
        grpprl = b"\x00" * 6
        prefix = b"\x01" + struct.pack("<H", len(grpprl)) + grpprl
    return prefix + b"\x02" + struct.pack("<I", len(plcpcd)) + plcpcd


def build_doc(
    path: str,
    segments: list[tuple[str, bool]],
    *,
    encrypted: bool = False,
    use_1table: bool = True,
    with_prc: bool = True,
    reverse_layout: bool = False,
) -> str:
    """``segments`` 는 ``[(텍스트, 압축여부)]``.

    ``reverse_layout=True`` 면 조각을 파일에 *역순* 으로 배치한다 — 조각표를
    무시하고 순차로 읽는 구현은 이때 순서가 뒤집혀 실패한다.
    """
    flags = 0x0004  # fComplex — 조각표 사용
    if use_1table:
        flags |= 0x0200
    if encrypted:
        flags |= 0x0100

    encoded = [
        (text, compressed,
         text.encode("cp1252") if compressed else text.encode("utf-16-le"))
        for text, compressed in segments
    ]

    order = list(range(len(encoded)))
    if reverse_layout:
        order.reverse()

    body = bytearray()
    offsets: dict[int, int] = {}
    for index in order:
        offsets[index] = TEXT_BASE + len(body)
        body += encoded[index][2]

    pieces = [
        (len(encoded[i][0]), offsets[i], encoded[i][1]) for i in range(len(encoded))
    ]
    clx = _clx(_plcpcd(pieces), with_prc=with_prc)

    total_chars = sum(len(t) for t, _c in segments)
    fib = _fib(flags=flags, ccp_text=total_chars, fc_clx=0, lcb_clx=len(clx))
    word_stream = bytes(fib) + bytes(body)

    table_name = "1Table" if use_1table else "0Table"
    return write_cfb(path, {"WordDocument": word_stream, table_name: clx})


def build_simple_doc(path: str, text: str) -> str:
    """조각표 없는 단순 문서 (fComplex 꺼짐) — 폴백 경로 검증용."""
    fib = _fib(flags=0x0200, ccp_text=len(text), fc_clx=0, lcb_clx=0)
    stream = bytes(fib) + text.encode("cp1252")
    return write_cfb(path, {"WordDocument": stream, "1Table": b""})
