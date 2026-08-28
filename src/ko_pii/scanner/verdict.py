"""파일 단위 위험등급 판정 — 규모 축 우선, 결합 축 가산.

왜 두 축인가
------------
:func:`ko_pii.analytics.score_combined_risk` 는 식별자가 1종이라도 있으면
무조건 ``CRITICAL`` 을 준다. 문서 하나를 가명화할 때는 맞는 판단이지만, PC
전수 스캔에 그대로 쓰면 **명함 파일 한 장까지 CRITICAL** 이 되어 담당자가
확인해야 할 목록이 수천 건으로 불어나고 결과가 무의미해진다.

그래서 등급은

1. **규모 축** — 검출 *건수* 와 *행 단위 반복성* 을 주 축으로 삼는다.
   급여대장은 RRN 이 42행 반복되고 명함은 1건이다. 이 차이가
   "개인정보파일"과 "개인정보가 한두 건 섞인 문서"를 가르는 가장 강한 신호다.
2. **결합 축** — 준식별자가 4종 이상 결합되면 한 단계 *올린다*. 내리는
   방향으로는 절대 작용하지 않는다.

임계값 기본값은 확정치가 아니다. 실제 업무문서에 정답 라벨을 붙여 측정한 뒤
:class:`~ko_pii.scanner.config.VerdictThresholds` 를 조정한다.
"""
from __future__ import annotations

from collections import Counter
from typing import Iterable, Sequence

from ko_pii.analytics.combined_risk import score_combined_risk
from ko_pii.core.types import DetectionResult
from ko_pii.scanner.config import VerdictThresholds
from ko_pii.scanner.types import VERDICT_ORDER, Verdict

#: 단독으로 개인을 특정하는 고유식별정보. 전부 체크섬·형식 검증을 거친다.
IDENTIFIER_LABELS: frozenset[str] = frozenset({
    "RRN", "FRN", "PASSPORT", "DRIVER_LICENSE",
})
#: 금융정보 — 1건만 있어도 유출 시 직접 피해로 이어진다.
#: :mod:`ko_pii.analytics` 는 CARD 를 *식별자* 로 분류하지만 여기서는 분리한다.
#: 영수증 한 장의 카드번호는 "개인정보파일"이 아니기 때문 — 규모 축에서
#: MEDIUM 으로 잡고, 대량이면 건수로 자연히 올라간다.
FINANCIAL_LABELS: frozenset[str] = frozenset({"CARD", "ACCOUNT"})
#: 연락처 — 단건은 흔하고 대량이면 명부다.
CONTACT_LABELS: frozenset[str] = frozenset({"PHONE", "EMAIL", "FAX"})
#: 행 반복성 산정에 쓰는 라벨 — 명부·대장류에서 행마다 반복되는 것들.
ROW_LABELS: frozenset[str] = IDENTIFIER_LABELS | {"PERSON"}


def _bump(verdict: Verdict) -> Verdict:
    """한 단계 위로. 최상위면 그대로."""
    idx = VERDICT_ORDER.index(verdict)
    return VERDICT_ORDER[min(idx + 1, len(VERDICT_ORDER) - 1)]


def count_identifier_rows(
    detections: Sequence[DetectionResult],
    text: str,
    records: Sequence[dict[str, str]] | None = None,
) -> int:
    """식별자 또는 성명이 등장한 *행/줄* 의 수.

    정형 파일(csv/xlsx)은 레코드 단위로, 그 외는 추출 텍스트의 줄 단위로 센다.
    같은 줄에 RRN 과 성명이 함께 있어도 1행으로 계산한다 — 세는 대상은
    검출 건수가 아니라 "사람 수"에 가까운 값이어야 한다.
    """
    row_detections = [d for d in detections if d.label in ROW_LABELS]
    if not row_detections:
        return 0

    if records:
        # 정형 파일: 각 레코드 값에 검출 텍스트가 들어 있는지로 판정.
        needles = {d.text for d in row_detections if d.text}
        if not needles:
            return 0
        hits = 0
        for record in records:
            joined = "\t".join(v for v in record.values() if v)
            if any(n in joined for n in needles):
                hits += 1
        if hits:
            return hits
        # 레코드 매칭이 실패하면(따옴표·서식 차이 등) 줄 기반으로 폴백.

    # 비정형: 검출 span 의 시작 오프셋이 몇 번째 줄인지로 묶는다.
    line_starts = _line_start_offsets(text)
    lines_hit = {_line_index(line_starts, d.start) for d in row_detections}
    return len(lines_hit)


def _line_start_offsets(text: str) -> list[int]:
    offsets = [0]
    start = 0
    while True:
        idx = text.find("\n", start)
        if idx == -1:
            break
        offsets.append(idx + 1)
        start = idx + 1
    return offsets


def _line_index(line_starts: Sequence[int], offset: int) -> int:
    """이진 탐색으로 오프셋이 속한 줄 번호."""
    lo, hi = 0, len(line_starts) - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if line_starts[mid] <= offset:
            lo = mid
        else:
            hi = mid - 1
    return lo


def decide(
    detections: Iterable[DetectionResult],
    rows: int,
    thresholds: VerdictThresholds | None = None,
) -> tuple[Verdict, dict[str, int], str]:
    """등급 · 라벨별 건수 · 결합 위험도 이름을 반환."""
    th = thresholds or VerdictThresholds()
    detections = list(detections)
    counts = Counter(d.label for d in detections)

    id_count = sum(counts[label] for label in IDENTIFIER_LABELS)
    contact_count = sum(counts[label] for label in CONTACT_LABELS)
    financial_count = sum(counts[label] for label in FINANCIAL_LABELS)

    if id_count >= th.critical_identifier_count or rows >= th.critical_rows:
        verdict = Verdict.CRITICAL
    elif id_count >= 1 or rows >= th.high_rows:
        verdict = Verdict.HIGH
    elif contact_count >= th.medium_contact_count or financial_count >= 1:
        verdict = Verdict.MEDIUM
    elif detections:
        verdict = Verdict.LOW
    else:
        verdict = Verdict.CLEAN

    combined = score_combined_risk(detections)
    # 결합 축은 올리는 방향으로만. CLEAN 을 올리면 검출 0건인 파일이
    # 등급을 받게 되므로 제외한다.
    if (
        th.combined_bump
        and verdict not in (Verdict.CRITICAL, Verdict.CLEAN)
        and len(combined.distinct_quasi) >= 4
    ):
        verdict = _bump(verdict)

    return verdict, dict(counts), combined.combined_risk.name
