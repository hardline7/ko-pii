"""XLS (Microsoft Excel 97-2003, BIFF8) 텍스트 추출.

BIFF 는 ``타입(2) 길이(2) 데이터`` 레코드의 연속이다. 셀 문자열은 대부분
SST(공유 문자열 테이블)에 모여 있고 셀 레코드는 그 색인만 갖는다.

CONTINUE 경계가 이 포맷의 함정
------------------------------
레코드 본문은 8224바이트를 넘을 수 없어 SST 는 ``CONTINUE`` 레코드로 쪼개진다.
그런데 **문자열 하나가 경계를 넘어갈 수 있고**, 넘어간 뒤에는 1바이트
``grbit`` 이 다시 나와 남은 부분이 8비트인지 UTF-16 인지 새로 지정한다.
이걸 무시하고 데이터를 단순 연결하면 경계 이후 문자열이 전부 깨진다 —
한글 시트에서 특히 치명적이라 이름·주소 열이 통째로 사라진다.

그래서 조각을 이어붙이되 *경계 위치를 기억* 하고, 문자를 읽다 경계를 만나면
grbit 을 소비해 인코딩을 다시 정한다.
"""
from __future__ import annotations

import struct
from typing import Iterator

from ko_pii.io_._ole import find_stream, open_ole, read_stream

# ── 레코드 타입 ──────────────────────────────────────────────────
_BOF = 0x0809
_EOF = 0x000A
_CONTINUE = 0x003C
_SST = 0x00FC
_LABELSST = 0x00FD
_LABEL = 0x0204
_RSTRING = 0x00D6
_NUMBER = 0x0203
_RK = 0x027E
_MULRK = 0x00BD
_FORMULA = 0x0006
_STRING = 0x0207
_BOUNDSHEET = 0x0085
_FILEPASS = 0x002F
_NOTE = 0x001C
_TXO = 0x01B6

#: XLUnicodeString grbit 비트.
_GRBIT_HIGH_BYTE = 0x01   # 1이면 UTF-16LE, 0이면 8비트(하위 바이트만)
_GRBIT_EXT_ST = 0x04
_GRBIT_RICH_ST = 0x08


def _records(data: bytes) -> Iterator[tuple[int, bytes]]:
    """스트림을 레코드 단위로. 손상·패딩 구간을 만나면 멈춘다."""
    offset = 0
    limit = len(data)
    while offset + 4 <= limit:
        rec_type, length = struct.unpack_from("<HH", data, offset)
        offset += 4
        if rec_type == 0 and length == 0:
            break  # 패딩(0으로 채운 꼬리) — 정상 종료로 본다
        if offset + length > limit:
            break
        yield rec_type, data[offset:offset + length]
        offset += length


class _SstReader:
    """SST 본문 + CONTINUE 를 경계 정보와 함께 읽는 커서."""

    def __init__(self, chunks: list[bytes]) -> None:
        self.data = b"".join(chunks)
        # 각 CONTINUE 가 시작되는 절대 오프셋 (첫 조각 뒤부터)
        self.boundaries: set[int] = set()
        position = 0
        for chunk in chunks[:-1]:
            position += len(chunk)
            self.boundaries.add(position)
        self.pos = 0

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def u8(self) -> int:
        value = self.data[self.pos]
        self.pos += 1
        return value

    def u16(self) -> int:
        value = struct.unpack_from("<H", self.data, self.pos)[0]
        self.pos += 2
        return int(value)

    def u32(self) -> int:
        value = struct.unpack_from("<I", self.data, self.pos)[0]
        self.pos += 4
        return int(value)

    def skip(self, count: int) -> None:
        self.pos = min(self.pos + count, len(self.data))

    def read_string(self) -> str:
        """XLUnicodeRichExtendedString 하나. 경계를 넘으면 grbit 재해석."""
        if self.remaining() < 3:
            self.pos = len(self.data)
            return ""
        cch = self.u16()
        grbit = self.u8()
        high_byte = bool(grbit & _GRBIT_HIGH_BYTE)
        run_count = self.u16() if grbit & _GRBIT_RICH_ST else 0
        ext_size = self.u32() if grbit & _GRBIT_EXT_ST else 0

        chars: list[str] = []
        read = 0
        while read < cch:
            if self.pos in self.boundaries and self.remaining() >= 1:
                # 경계를 막 넘었다 — 남은 부분의 인코딩이 새로 지정된다.
                high_byte = bool(self.u8() & _GRBIT_HIGH_BYTE)
            width = 2 if high_byte else 1
            available = self.remaining()
            if available < width:
                break
            # 다음 경계까지 읽을 수 있는 문자 수
            next_boundary = min(
                (b for b in self.boundaries if b > self.pos), default=len(self.data)
            )
            span = min((next_boundary - self.pos) // width, cch - read)
            if span <= 0:
                span = 1
            raw = self.data[self.pos:self.pos + span * width]
            self.pos += len(raw)
            chars.append(
                raw.decode("utf-16-le" if high_byte else "latin-1", errors="replace")
            )
            read += span

        self.skip(run_count * 4)
        self.skip(ext_size)
        return "".join(chars)


def _read_sst(chunks: list[bytes]) -> list[str]:
    reader = _SstReader(chunks)
    if reader.remaining() < 8:
        return []
    reader.u32()                 # cstTotal — 참조 횟수 총합, 쓰지 않는다
    unique = reader.u32()
    out: list[str] = []
    for _ in range(unique):
        if reader.remaining() <= 0:
            break
        out.append(reader.read_string())
    return out


def _short_string(data: bytes, offset: int, cch_width: int = 2) -> str:
    """레코드 안에 직접 박힌 문자열 (CONTINUE 없음).

    ``cch_width`` 가 문자 수 필드의 바이트 폭이다. 대부분의 셀 레코드는
    ``XLUnicodeString`` 이라 2바이트지만, ``BOUNDSHEET`` 의 시트명만
    ``ShortXLUnicodeString`` 이라 **1바이트**다. 이걸 2바이트로 읽으면 grbit
    자리에 이름의 첫 글자가 들어와 UTF-16 으로 오해되고 시트명이 깨진다.
    """
    if offset + cch_width + 1 > len(data):
        return ""
    if cch_width == 1:
        cch = data[offset]
    else:
        cch = struct.unpack_from("<H", data, offset)[0]
    grbit = data[offset + cch_width]
    body = data[offset + cch_width + 1:]
    if grbit & _GRBIT_HIGH_BYTE:
        return body[:cch * 2].decode("utf-16-le", errors="replace")
    return body[:cch].decode("latin-1", errors="replace")


def _rk_to_number(rk: int) -> float:
    """RK 인코딩 → 수치. 하위 2비트가 배수/정수 여부를 나타낸다."""
    is_int = rk & 0x02
    is_div100 = rk & 0x01
    if is_int:
        value = float(rk >> 2 | ~0x3FFFFFFF if rk & 0x20000000 else rk >> 2)
    else:
        value = struct.unpack("<d", struct.pack("<Q", (rk & 0xFFFFFFFC) << 32))[0]
    return value / 100 if is_div100 else value


def _format_number(value: float) -> str:
    # 정수로 떨어지면 정수로 — 사번·전화번호가 셀에 숫자로 들어간 경우
    # "1012345678.0" 처럼 나오면 패턴 매칭이 어긋난다.
    if value == int(value) and abs(value) < 1e15:
        return str(int(value))
    return repr(value)


def read_text(path: str) -> str:
    """``.xls`` 의 문자열·수치 셀과 시트명을 텍스트로."""
    ole = open_ole(path)
    try:
        name = find_stream(ole, ("Workbook", "Book"))
        if name is None:
            raise ValueError("Workbook 스트림이 없습니다")
        data = read_stream(ole, name)
    finally:
        ole.close()

    sheet_names: list[str] = []
    sst: list[str] = []
    #: (시트 순번, 행, 열) → 값. 행 구조를 살려야 하는 이유는 두 가지다.
    #: 하나는 ``identifier_rows`` 산정 — 셀을 한 줄에 하나씩 뱉으면 5명짜리
    #: 명부가 20행으로 세어진다. 다른 하나는 검출 정확도 — 이름과 주소가
    #: 같은 줄에 있어야 문맥 점수기가 제대로 동작한다.
    cells: dict[tuple[int, int, int], str] = {}
    sheet_index = 0
    seen_bof = 0

    sst_chunks: list[bytes] | None = None
    for rec_type, body in _records(data):
        if rec_type == _FILEPASS:
            raise ValueError("workbook is encrypted or password protected")

        # SST 는 뒤따르는 CONTINUE 까지 모아야 완성된다.
        if sst_chunks is not None:
            if rec_type == _CONTINUE:
                sst_chunks.append(body)
                continue
            sst = _read_sst(sst_chunks)
            sst_chunks = None

        if rec_type == _BOF:
            seen_bof += 1
            # 첫 BOF 는 워크북 전역 substream, 이후가 시트다.
            sheet_index = max(0, seen_bof - 2)
        elif rec_type == _SST:
            sst_chunks = [body]
        elif rec_type == _BOUNDSHEET:
            # lbPlyPos(4) + hsState(1) + dt(1) 뒤에 ShortXLUnicodeString
            sheet_names.append(_short_string(body, 6, cch_width=1))
        elif rec_type == _LABELSST and len(body) >= 10:
            index = struct.unpack_from("<I", body, 6)[0]
            if 0 <= index < len(sst):
                _put(cells, sheet_index, body, sst[index])
        elif rec_type in (_LABEL, _RSTRING) and len(body) >= 6:
            _put(cells, sheet_index, body, _short_string(body, 6))
        elif rec_type == _NUMBER and len(body) >= 14:
            _put(cells, sheet_index, body,
                 _format_number(struct.unpack_from("<d", body, 6)[0]))
        elif rec_type == _RK and len(body) >= 10:
            _put(cells, sheet_index, body, _format_number(
                _rk_to_number(struct.unpack_from("<I", body, 6)[0])
            ))
        elif rec_type == _MULRK and len(body) >= 6:
            row, first_col = struct.unpack_from("<HH", body, 0)
            count = (len(body) - 6) // 6
            for i in range(count):
                rk = struct.unpack_from("<I", body, 4 + i * 6 + 2)[0]
                cells[(sheet_index, row, first_col + i)] = _format_number(
                    _rk_to_number(rk)
                )
        elif rec_type == _STRING and len(body) >= 3:
            # 수식 결과 문자열 — 좌표가 없어 직전 FORMULA 셀에 붙는다.
            # 행 배치를 알 수 없으므로 별도 줄로 남긴다.
            extra = _short_string(body, 0)
            if extra:
                cells[(sheet_index, _ORPHAN_ROW, len(cells))] = extra

    if sst_chunks is not None:
        sst = _read_sst(sst_chunks)
        # SST 가 파일 끝에 있으면 LABELSST 를 이미 지나쳤을 수 있다 —
        # 실제 BIFF8 은 SST 가 셀 레코드보다 앞이라 이 경로는 방어용이다.

    return _render(sheet_names, cells)


#: 좌표가 없는 값(수식 결과 문자열 등)을 모아 둘 가상 행.
_ORPHAN_ROW = 1 << 20


def _put(
    cells: dict[tuple[int, int, int], str],
    sheet: int,
    body: bytes,
    value: str,
) -> None:
    """셀 레코드 선두의 row(2)·col(2) 로 값을 배치."""
    if not value:
        return
    row, col = struct.unpack_from("<HH", body, 0)
    cells[(sheet, row, col)] = value


def _render(
    sheet_names: list[str],
    cells: dict[tuple[int, int, int], str],
) -> str:
    """시트별로 행을 복원해 탭 구분 텍스트로. xlsx 리더와 같은 형태."""
    parts: list[str] = []
    sheets = sorted({key[0] for key in cells}) or [0]
    for sheet in sheets:
        name = sheet_names[sheet] if sheet < len(sheet_names) else ""
        if name:
            parts.append(name)
        rows: dict[int, dict[int, str]] = {}
        for (s_index, row, col), value in cells.items():
            if s_index == sheet:
                rows.setdefault(row, {})[col] = value
        for row in sorted(rows):
            columns = rows[row]
            width = max(columns) + 1
            parts.append("\t".join(columns.get(c, "") for c in range(width)))
    # 값이 없는 시트의 이름도 남긴다 — 시트명 자체가 단서가 된다.
    for index, name in enumerate(sheet_names):
        if name and index not in sheets:
            parts.append(name)
    return "\n".join(p for p in parts if p.strip())
