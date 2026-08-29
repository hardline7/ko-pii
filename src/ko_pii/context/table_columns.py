"""추출된 평문에서 **표 구조를 되살려** 열 머리글을 값에 연결한다.

키워드 앵커 방식 검출기(계좌번호처럼 값만 봐서는 다른 숫자와 구분되지 않는
라벨)는 키워드가 값 *바로 옆* 에 있어야 동작한다. 그런데 명부·엑셀에서는
머리글이 값과 **다른 셀**에 있다::

    성명  주민등록번호     연락처         계좌번호
    김진호 880101-1234568  010-3211-9502  110-123-456789

여기서 ``계좌번호`` 와 ``110-123-456789`` 사이에는 줄바꿈과 세 개의 셀이
있어 인접성 규칙이 전부 실패한다. 국내 PC 에서 가장 흔한 개인정보 파일이
명부라는 점을 생각하면 그냥 두면 안 되는 구멍이다.

두 배치를 모두 다룬다.

열 방향 (머리글 행 + 데이터 행)
    ``성명,주민등록번호,계좌번호`` 다음 줄부터 같은 열 인덱스의 셀.

행 방향 (첫 셀이 머리글, 나머지가 값)
    ``계좌번호,110-123-456789,352-0123-4567-89`` — 카드형 양식에서 나온다.

오탐을 줄이려고 **머리글로 인식되는 셀이 2개 이상** 인 표만 인정한다.
숫자 하나가 우연히 ``계좌`` 라는 낱말 근처에 있는 문서와, 실제 명부를
가르는 최소 조건이다.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterator

from ko_pii.dictionaries.column_headers import HEADER_MAP

#: 셀 구분자 후보. 우선순위 순 — 탭이 가장 확실하고, 파이프·세미콜론·콤마 순.
_DELIMITERS = ("\t", "|", ";", ",")

#: 표로 인정할 최소 머리글 수. 1 개면 평범한 문장도 표로 오인된다.
_MIN_HEADERS = 2

#: 표로 인정할 최소 행 수 (머리글 행 포함).
_MIN_ROWS = 2

#: 셀 양끝에서 벗겨낼 따옴표·괄호. SQL 덤프(``'김진호'``)와
#: JSON(``"계좌번호": "110-..."``) 이 값에 이런 껍질을 남긴다.
#: ``\r`` 은 CRLF 로 저장된 CSV 에서 **마지막 열에만** 남아, 그 열의 머리글만
#: 사전 조회에 실패한다 — 명부의 끝 열이 통째로 미탐이 되는 조용한 구멍이다.
_CELL_TRIM = " \t\r　'\"`’”“‘()[]{}"

_HEADER_LOOKUP: dict[str, str] = {
    key.replace(" ", "").casefold(): label for key, label in HEADER_MAP.items()
}

#: 한 줄이 표의 행이 되기 위한 최대 길이. 아주 긴 줄(로그 한 줄 등)을
#: 콤마로 쪼개면 수백 칸이 나와 비용만 커진다.
_MAX_LINE_CHARS = 4000


@dataclass(frozen=True)
class ColumnValue:
    """머리글이 라벨을 지정해 준 값 셀."""

    label: str
    header: str
    text: str
    start: int
    end: int


def _lookup(cell: str) -> str | None:
    key = cell.strip(_CELL_TRIM).replace(" ", "").casefold()
    if not key:
        return None
    return _HEADER_LOOKUP.get(key)


def _split_cells(line: str, offset: int, delimiter: str) -> list[tuple[str, int, int]]:
    """``(셀 원문, 시작, 끝)`` — 시작/끝은 **원본 텍스트 기준** 이고
    양끝 공백·따옴표를 벗겨낸 뒤의 좌표다."""
    cells: list[tuple[str, int, int]] = []
    pos = 0
    for raw in line.split(delimiter):
        start = pos
        pos += len(raw) + len(delimiter)
        lead = len(raw) - len(raw.lstrip(_CELL_TRIM))
        trimmed = raw.strip(_CELL_TRIM)
        cells.append((trimmed, offset + start + lead,
                      offset + start + lead + len(trimmed)))
    return cells


def _width(row: list[tuple[str, int, int]]) -> int:
    """줄 끝의 빈 칸을 뺀 실제 칸 수."""
    width = len(row)
    while width and not row[width - 1][0]:
        width -= 1
    return width


def _lines(text: str) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    pos = 0
    for line in text.split("\n"):
        if line.strip() and len(line) <= _MAX_LINE_CHARS:
            out.append((line, pos))
        pos += len(line) + 1
    return out


def _pick_delimiter(lines: list[tuple[str, int]]) -> str | None:
    """가장 많은 줄에서 일관되게 칸을 만드는 구분자."""
    best: tuple[int, str] | None = None
    for delimiter in _DELIMITERS:
        hits = sum(1 for line, _ in lines if delimiter in line)
        if hits >= _MIN_ROWS and (best is None or hits > best[0]):
            best = (hits, delimiter)
    return best[1] if best else None


def iter_column_values(text: str, label: str) -> Iterator[ColumnValue]:
    """``label`` 열에 속한 값 셀을 산출."""
    lines = _lines(text)
    delimiter = _pick_delimiter(lines)
    if delimiter is None:
        return
    rows = [_split_cells(line, offset, delimiter) for line, offset in lines
            if delimiter in line]
    if len(rows) < _MIN_ROWS:
        return

    yielded: set[tuple[int, int]] = set()

    def emit(header: str, cell: tuple[str, int, int]) -> Iterator[ColumnValue]:
        value, start, end = cell
        if not value or (start, end) in yielded:
            return
        if _lookup(value) is not None:
            return          # 머리글이 반복된 행 — 값이 아니다
        yielded.add((start, end))
        yield ColumnValue(label=label, header=header, text=value,
                          start=start, end=end)

    # ── 열 방향: 머리글 행을 찾고 그 아래 행들의 같은 열 ──────────────
    for index, header_row in enumerate(rows):
        mapped = {i: _lookup(cell) for i, (cell, _s, _e) in enumerate(header_row)}
        recognized = {i: name for i, name in mapped.items() if name}
        if len(recognized) < _MIN_HEADERS:
            continue
        targets = [i for i, name in recognized.items() if name == label]
        if not targets:
            continue
        for data_row in rows[index + 1:]:
            # 칸 수를 머리글과 **정확히** 비교하면 표가 여기서 끊긴 것으로
            # 오판한다. 두 가지가 정상적으로 칸 수를 바꾸기 때문이다.
            #   - SQL 덤프의 ``(...),`` 는 줄 끝 구분자가 빈 칸을 하나 더 만든다.
            #   - 스프레드시트 리더는 **줄 끝의 빈 칸을 생략** 한다. 미기재
            #     항목이 뒤쪽 열에 있는 명부가 여기서 통째로 끊겼다.
            # 줄 끝의 빈 칸을 뺀 폭이 머리글보다 넓어지면 다른 표로 본다.
            if _width(data_row) > len(header_row) or len(data_row) < 2:
                break       # 표가 끝났다
            if len({i for i, (c, _s, _e) in enumerate(data_row)
                    if _lookup(c)}) >= _MIN_HEADERS:
                break       # 다음 표의 머리글 행
            for i in targets:
                if i < len(data_row):
                    yield from emit(header_row[i][0], data_row[i])

    # ── 행 방향: 첫 셀이 머리글, 나머지가 값 ────────────────────────
    leading = [_lookup(row[0][0]) for row in rows]
    if sum(1 for name in leading if name) >= _MIN_HEADERS:
        for row, name in zip(rows, leading):
            if name != label:
                continue
            for cell in row[1:]:
                yield from emit(row[0][0], cell)

