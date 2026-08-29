"""DOC (Microsoft Word 97-2003) 텍스트 추출.

왜 조각표(piece table)를 파싱하는가
-----------------------------------
흔히 쓰이는 간이 방식은 FIB 의 ``fcMin``~``fcMac`` 구간을 통째로 읽는 것인데,
Word 가 빠른 저장(fast save)을 하거나 문서에 유니코드가 섞이면 본문이 여러
조각으로 흩어지고 그 구간은 더 이상 연속된 텍스트가 아니다. 실제 업무
문서 대부분이 이에 해당해서, 간이 방식은 본문 일부만 읽거나 깨진 바이트를
텍스트로 내놓는다. 개인정보 점검에서 이는 곧 **미탐** 이다.

그래서 명세(MS-DOC)대로 간다::

    WordDocument 스트림
      FibBase          → 암호화 여부, 어느 Table 스트림을 쓰는지
      fcClx / lcbClx   → Table 스트림 안 Clx 위치 (오프셋 0x01A2)
    Table 스트림 (0Table 또는 1Table)
      Clx → Pcdt → PlcPcd → 조각별 (문자위치, 파일오프셋, 압축여부)

각 조각은 8비트 압축(ANSI) 또는 UTF-16LE 다. 한글은 1바이트로 표현할 수
없어 항상 비압축 조각에 들어가므로, 두 경로를 모두 처리해야 한글 문서의
본문이 온전히 나온다.
"""
from __future__ import annotations

from typing import Iterator

from ko_pii.io_._ole import find_stream, open_ole, read_stream

#: WordDocument 스트림 선두 시그니처.
_WIDENT = 0xA5EC

#: FibBase 플래그 (오프셋 0x000A) 비트.
_FLAG_COMPLEX = 0x0004      # fComplex — 빠른 저장. 조각표가 반드시 필요하다.
_FLAG_ENCRYPTED = 0x0100    # fEncrypted
_FLAG_WHICH_TBL = 0x0200    # fWhichTblStm — 0Table / 1Table 선택
_FLAG_CRYPTO = 0x8000       # fObfuscated / XOR 난독화

#: fibRgFcLcbBlob 안 fcClx/lcbClx 의 고정 오프셋 (Word 97 FIB).
_FC_CLX_OFFSET = 0x01A2

#: Clx 내부 구조 태그.
_CLX_PRC = 0x01     # 서식 묶음 — 건너뛴다
_CLX_PCDT = 0x02    # 조각표

#: Pcd.fc 의 압축 플래그. 서면 8비트 문자, 실제 오프셋은 절반.
_FC_COMPRESSED = 0x40000000
_FC_MASK = 0x3FFFFFFF

#: Word 본문 제어문자 → 출력 문자.
#: 0x0D 문단끝, 0x07 셀/행끝, 0x0B 강제 줄바꿈, 0x0C 페이지 나눔.
_CONTROL_MAP = {
    0x07: "\t",
    0x09: "\t",   # 탭 — 지우면 "성명<TAB>김진호" 가 "성명김진호" 로 붙는다
    0x0A: "\n",
    0x0B: "\n",
    0x0C: "\n",
    0x0D: "\n",
    0x1E: "-",   # 붙임표(non-breaking hyphen)
    0x1F: "",    # 선택적 하이픈
    0xA0: " ",   # 줄바꿈 없는 공백
}
#: 필드 코드 구간 표시자. 0x13 시작 ~ 0x14 구분자까지는 코드라 버린다.
_FIELD_BEGIN, _FIELD_SEPARATOR, _FIELD_END = 0x13, 0x14, 0x15


def _u16(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 2], "little")


def _u32(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 4], "little")


def _i32(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 4], "little", signed=True)


def _check_header(doc: bytes) -> int:
    """FibBase 검증 후 플래그 반환. 암호화면 예외."""
    if len(doc) < _FC_CLX_OFFSET + 8:
        raise ValueError("WordDocument 스트림이 너무 짧습니다")
    if _u16(doc, 0) != _WIDENT:
        raise ValueError("Word 문서 시그니처가 아닙니다")
    flags = _u16(doc, 0x000A)
    if flags & (_FLAG_ENCRYPTED | _FLAG_CRYPTO):
        # 스캐너가 'encrypted' 를 열람불가 사유로 분류한다.
        raise ValueError("document is encrypted or password protected")
    return flags


def _piece_table(table: bytes, fc_clx: int, lcb_clx: int) -> list[tuple[int, int, bool]]:
    """Clx 를 파싱해 ``[(문자수, 파일오프셋, 압축여부)]`` 반환.

    Clx 는 Prc(서식) 여러 개 뒤에 Pcdt(조각표) 하나가 오는 구조다.
    """
    if lcb_clx <= 0 or fc_clx < 0 or fc_clx + lcb_clx > len(table):
        return []
    clx = table[fc_clx:fc_clx + lcb_clx]

    cursor = 0
    while cursor < len(clx):
        tag = clx[cursor]
        if tag == _CLX_PRC:
            if cursor + 3 > len(clx):
                return []
            cb_grpprl = _u16(clx, cursor + 1)
            cursor += 3 + cb_grpprl
            continue
        if tag != _CLX_PCDT:
            return []

        if cursor + 5 > len(clx):
            return []
        lcb = _u32(clx, cursor + 1)
        plc = clx[cursor + 5:cursor + 5 + lcb]
        return _parse_plcpcd(plc)
    return []


def _parse_plcpcd(plc: bytes) -> list[tuple[int, int, bool]]:
    """PlcPcd: CP 배열(n+1개 int32) + Pcd 배열(n개 8바이트)."""
    if len(plc) < 4 + 8:
        return []
    # n*(4+8) + 4 == len  →  n = (len - 4) / 12
    count = (len(plc) - 4) // 12
    if count <= 0:
        return []

    pieces: list[tuple[int, int, bool]] = []
    pcd_base = (count + 1) * 4
    for i in range(count):
        cp_start = _i32(plc, i * 4)
        cp_end = _i32(plc, (i + 1) * 4)
        chars = cp_end - cp_start
        if chars <= 0:
            continue
        fc_raw = _u32(plc, pcd_base + i * 8 + 2)
        compressed = bool(fc_raw & _FC_COMPRESSED)
        fc = (fc_raw & _FC_MASK) // 2 if compressed else (fc_raw & _FC_MASK)
        pieces.append((chars, fc, compressed))
    return pieces


def _decode_piece(doc: bytes, chars: int, fc: int, compressed: bool) -> str:
    if compressed:
        raw = doc[fc:fc + chars]
        # 압축 조각은 코드포인트의 하위 바이트만 담는다. cp1252 가
        # 0x80-0x9F 구간까지 실제 문자로 매핑해 주므로 그대로 쓴다.
        return raw.decode("cp1252", errors="replace")
    raw = doc[fc:fc + chars * 2]
    return raw.decode("utf-16-le", errors="replace")


def _clean(text: str) -> Iterator[str]:
    """제어문자를 정리하고 필드 코드 구간을 버린다."""
    in_field_code = False
    for ch in text:
        code = ord(ch)
        if code == _FIELD_BEGIN:
            in_field_code = True
            continue
        if code == _FIELD_SEPARATOR:
            in_field_code = False
            continue
        if code == _FIELD_END:
            in_field_code = False
            continue
        if in_field_code:
            continue
        if code in _CONTROL_MAP:
            yield _CONTROL_MAP[code]
            continue
        if code < 0x20 or code == 0x7F:
            # 그림·각주 참조 등 데이터 없는 제어문자. **지우지 않고** 공백으로
            # 바꾼다 — 삭제하면 양옆 값이 붙어 둘 다 미탐이 된다.
            yield " "
            continue
        yield ch


def read_text(path: str) -> str:
    """``.doc`` 본문 텍스트."""
    ole = open_ole(path)
    try:
        name = find_stream(ole, ("WordDocument",))
        if name is None:
            raise ValueError("WordDocument 스트림이 없습니다")
        doc = read_stream(ole, name)
        flags = _check_header(doc)

        table_name = find_stream(
            ole, ("1Table",) if flags & _FLAG_WHICH_TBL else ("0Table",)
        ) or find_stream(ole, ("1Table", "0Table"))
        table = read_stream(ole, table_name) if table_name else b""
    finally:
        ole.close()

    fc_clx = _u32(doc, _FC_CLX_OFFSET)
    lcb_clx = _u32(doc, _FC_CLX_OFFSET + 4)
    pieces = _piece_table(table, fc_clx, lcb_clx)

    if not pieces:
        # 조각표가 없는 단순 문서 — FibRgLw97.ccpText 만큼 본문 시작 위치부터.
        # 이 경로는 fComplex 가 꺼진 문서에서만 정당하다.
        if flags & _FLAG_COMPLEX:
            raise ValueError("조각표를 읽지 못했습니다 (fast-save 문서)")
        ccp_text = _u32(doc, 0x004C)
        if ccp_text <= 0:
            return ""
        pieces = [(ccp_text, 0x0800, True)]

    parts = [_decode_piece(doc, chars, fc, comp) for chars, fc, comp in pieces]
    return "".join(_clean("".join(parts)))
