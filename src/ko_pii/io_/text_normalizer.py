"""PDF 등에서 추출된 텍스트의 불필요 줄바꿈/공백 정규화 + offset 역매핑.

PDF 텍스트 추출기는 글자 좌표 기반이라:
1. 단어/숫자 중간에 줄바꿈 삽입 (pypdf 흔함)
2. 서식 칸별 입력 시 글자 사이 공백 삽입 (주민번호: "9 5 1 2 3 0 - 1 8 5 0 4 3 1")

사용:
    normalized, offset_map = normalize_for_detection(raw_pdf_text)
    detections = detect_all(normalized)
    remapped = remap_offsets(detections, offset_map)
"""
from __future__ import annotations

import bisect
import re
from dataclasses import replace
from typing import TYPE_CHECKING

from ko_pii.dictionaries.field_labels import (
    line_start_alternation as field_label_alternation,
)

if TYPE_CHECKING:
    from ko_pii.core.types import DetectionResult

# --- 줄바꿈 정규화 패턴 ---
_MID_PII_NEWLINE = re.compile(
    r'(?<=[0-9\-])\n(?=[0-9\-])'
    r'|'
    r'(?<=[A-Za-z])\n(?=[0-9])'
    r'|'
    r'(?<=[0-9])\n(?=[A-Za-z])'
)
_MID_KOREAN_NEWLINE = re.compile(r'(?<=[가-힣])\n(?=[가-힣])')

# 한글-줄바꿈-한글 이어붙이기의 예외: 다음 줄이 **새 항목**으로 시작하면
# 잇지 않는다. "성명 김진호\n주민등록번호 880101-..." 를 이어 붙이면
# "김진호주민등록번호" 가 되어 **이름이 통째로 사라진다** — 신청서·이력서
# 양식에서 가장 흔한 배치라 영향이 크다.
# 라벨 뒤에 한글이 이어지면("이름을 부르며") 항목 머리글이 아니라 문장이다.
_NEW_FIELD_LINE = re.compile(
    r'[ \t\u3000]*(?:' + field_label_alternation() + r')(?![가-힣])'
)

# 세로 배치 양식 — 라벨이 한 줄을 통째로 쓰고 값이 다음 줄에 온다.
# 이어 붙이면 ``성명`` + ``김진호`` 가 ``성명김진호`` 가 되어 **이름이
# 사라진다.** 위 규칙은 *다음* 줄만 보므로 이쪽은 따로 본다.
_FIELD_LABEL_LINE = re.compile(
    r'[ \t\u3000]*(?:' + field_label_alternation() + r')[ \t\u3000]*'
)
_SOFT_LINEBREAK = re.compile(r'(?<!\n)\n(?!\n)')

# --- 칸별 공백 정규화 패턴 ---
# "9 5 1 2 3 0 - 1 8 5 0 4 3 1" → "951230-1850431"
# 공백(space)만 — 줄바꿈(\n) 제외
# 기본: "9 5 1 2 3 0 - 1 8 5 0 4 3 1" (숫자 사이 공백 1개)
_SPACED_FIELD = re.compile(
    r'(?<![0-9A-Za-z\-])'
    r'([0-9](?: [0-9\-]){4,})'   # 숫자 칸만 — 영문 단어("I a m f i n e") 과수축 방지
    r'(?![0-9A-Za-z\-]| [0-9\-])'
)

# 확장: "49 9 - 8 7- 0 3 8" (하이픈 양쪽에 공백이 불균일)
# 숫자/하이픈이 공백으로 구분되되 하이픈 앞뒤 공백이 있거나 없을 수 있음
_SPACED_FIELD_WITH_HYPHEN = re.compile(
    r'(?<![0-9A-Za-z\-])'
    r'(\d[\d ]{2,}\s*-\s*[\d ]{1,}\s*-?\s*[\d ]{2,}\d)'
    r'(?![0-9])'
)


#: 칸별 입력으로 볼 수 있는 그룹의 최대 자릿수.
#: "49 9 - 8 7- 0 3 8" 처럼 1~2자리씩 끊긴 것이 서식 칸 입력이다.
#: 3자리 이상 덩어리 사이의 공백은 값과 값을 가르는 구분자로 본다.
_MAX_FIELD_GROUP_DIGITS = 2


def _is_form_field_spacing(fragment: str) -> bool:
    """공백이 *한 값 안의* 칸 구분인지, *값과 값* 사이 구분인지 판정.

    하이픈 패턴은 ``[\d ]{1,}`` 로 공백을 자유롭게 삼켜서, 이웃한 두 값
    사이의 공백까지 지워 하나로 붙여 버린다. 예를 들어
    ``"880101-1234568 010-1111-2222"`` 가 ``"880101-1234568010-1111-2222"``
    가 되어 **주민번호와 전화번호가 둘 다 미탐** 이 된다. 명부에서 가장 흔한
    배치라 영향이 크다.

    구분 규칙: 공백이 하이픈에 붙어 있으면(``"010 - 1234"``) 표기 변형이고,
    양옆이 모두 숫자면서 어느 한쪽이라도 3자리 이상이면 값 경계로 본다.
    """
    length = len(fragment)
    index = 0
    while index < length:
        if fragment[index] != " ":
            index += 1
            continue
        start = index
        while index < length and fragment[index] == " ":
            index += 1
        before = fragment[start - 1] if start > 0 else ""
        after = fragment[index] if index < length else ""
        if before == "-" or after == "-":
            continue  # " - " 구분자 표기 — 정상

        left = 0
        cursor = start - 1
        while cursor >= 0 and fragment[cursor].isdigit():
            left += 1
            cursor -= 1
        right = 0
        cursor = index
        while cursor < length and fragment[cursor].isdigit():
            right += 1
            cursor += 1
        if max(left, right) > _MAX_FIELD_GROUP_DIGITS:
            return False
    return True


def _overlaps(starts: list[int], ends: list[int], s: int, e: int) -> bool:
    """``[s, e)`` 가 이미 잡힌 구간과 겹치는가.

    ``starts`` 는 오름차순이고 구간끼리는 겹치지 않는다 (``finditer`` 보장).
    """
    index = bisect.bisect_right(starts, s) - 1
    if index >= 0 and ends[index] > s:       # s 를 품는 구간이 있다
        return True
    index = bisect.bisect_left(starts, e) - 1
    return index >= 0 and starts[index] < e <= ends[index]


def _collapse_spaced_field(text: str) -> tuple[str, list[int]]:
    """칸별 공백 패턴의 공백을 제거하고 offset 맵 반환."""
    # 두 패턴의 매치를 합쳐서 위치순 정렬
    matches: list[tuple[int, int]] = []
    for m in _SPACED_FIELD.finditer(text):
        matches.append((m.start(), m.end()))
    # 겹침 판정은 이분 탐색으로. 선형으로 훑으면 칸이 많은 서식에서 O(n²) 가
    # 된다 — 2 만 5 천 칸짜리 명부 PDF 하나에 18 초가 걸렸다. 전수 스캔이라
    # 파일 하나의 이 비용이 그대로 점검 시간이 된다.
    starts = [ms for ms, _me in matches]
    ends = [me for _ms, me in matches]
    for m in _SPACED_FIELD_WITH_HYPHEN.finditer(text):
        # 기본 패턴과 겹치지 않는 경우만 추가
        s, e = m.start(), m.end()
        if _overlaps(starts, ends, s, e):
            continue
        # 값과 값 사이의 공백까지 지워 두 PII 를 하나로 붙이는 것을 막는다.
        if not _is_form_field_spacing(m.group(1)):
            continue
        matches.append((s, e))
        index = bisect.bisect_left(starts, s)   # 정렬을 유지해야 이분 탐색이 산다
        starts.insert(index, s)
        ends.insert(index, e)
    matches.sort()

    result: list[str] = []
    offset_map: list[int] = []
    last_end = 0
    for ms, me in matches:
        for i in range(last_end, ms):
            result.append(text[i])
            offset_map.append(i)
        for j in range(ms, me):
            ch = text[j]
            if ch == ' ':
                continue
            result.append(ch)
            offset_map.append(j)
        last_end = me
    for i in range(last_end, len(text)):
        result.append(text[i])
        offset_map.append(i)
    return ''.join(result), offset_map


def normalize_for_detection(
    text: str,
    *,
    aggressive: bool = False,
    join_korean_wrap: bool = True,
) -> tuple[str, list[int]]:
    """PDF 추출 텍스트를 PII 검출용으로 정규화.

    Returns (normalized, offset_map).
    offset_map[i] = normalized[i]에 대응하는 원본 위치.

    Parameters
    ----------
    join_korean_wrap:
        한글-줄바꿈-한글 을 이어 붙일지. PDF 처럼 **줄바꿈이 단순 줄맞춤**인
        텍스트에서는 ``"서울특별\n시"`` 를 붙여야 주소가 검출된다.

        반대로 표·명부처럼 **줄바꿈이 레코드 구분자**인 텍스트에서는 이어
        붙이면 안 된다. 한 열짜리 성명 명부가
        ``"성명\n홍길동\n김철수"`` → ``"성명홍길동김철수"`` 가 되어
        **모든 이름이 사라진다.** 국내에서 가장 흔한 명부 형태라 영향이 크다.
        그래서 dispatcher 는 PDF 에만 True 를 준다.
    """
    # Phase 1: 칸별 공백 정규화 (줄바꿈은 유지 — 토큰 경계)
    text_p1, map_p1 = _collapse_spaced_field(text)

    # Phase 2: 줄바꿈 정규화
    remove_positions: set[int] = set()
    if join_korean_wrap:
        for m in _MID_KOREAN_NEWLINE.finditer(text_p1):
            if _NEW_FIELD_LINE.match(text_p1, m.start() + 1):
                continue
            line_start = text_p1.rfind("\n", 0, m.start()) + 1
            if _FIELD_LABEL_LINE.fullmatch(text_p1, line_start, m.start()):
                continue
            remove_positions.add(m.start())

    replace_positions: set[int] = set()
    for m in _MID_PII_NEWLINE.finditer(text_p1):
        pos = m.start()
        if pos not in remove_positions:
            replace_positions.add(pos)
    if aggressive:
        for m in _SOFT_LINEBREAK.finditer(text_p1):
            pos = m.start()
            if pos not in remove_positions and pos not in replace_positions:
                replace_positions.add(pos)

    # Phase 3: 최종 텍스트 + 원본 기준 offset 맵
    result: list[str] = []
    offset_map: list[int] = []
    for i, ch in enumerate(text_p1):
        if i in remove_positions:
            continue
        if i in replace_positions:
            result.append(' ')
            offset_map.append(map_p1[i])
            continue
        result.append(ch)
        offset_map.append(map_p1[i])
    return ''.join(result), offset_map


def remap_offsets(
    detections: list[DetectionResult],
    offset_map: list[int],
) -> list[DetectionResult]:
    """정규화 텍스트 기준 offset을 원본 텍스트 기준으로 역매핑."""
    n = len(offset_map)
    remapped: list[DetectionResult] = []
    for det in detections:
        new_start = offset_map[det.start] if det.start < n else det.start
        if det.end > 0 and det.end - 1 < n:
            new_end = offset_map[det.end - 1] + 1
        else:
            new_end = det.end
        remapped.append(replace(det, start=new_start, end=new_end))
    return remapped
