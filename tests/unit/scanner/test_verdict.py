"""등급 판정 — 경계값과 2축 구조 검증."""
from __future__ import annotations

import pytest

from ko_pii.core.types import DetectionResult, RiskLevel
from ko_pii.scanner import VerdictThresholds, Verdict, count_identifier_rows, decide


def det(label: str, text: str = "x", start: int = 0) -> DetectionResult:
    return DetectionResult(
        label=label, text=text, start=start, end=start + len(text),
        risk_level=RiskLevel.HIGH, confidence=1.0,
    )


TH = VerdictThresholds()


class TestScaleAxis:
    def test_no_detection_is_clean(self):
        verdict, counts, _ = decide([], 0, TH)
        assert verdict is Verdict.CLEAN
        assert counts == {}

    @pytest.mark.parametrize("n,expected", [(4, Verdict.HIGH), (5, Verdict.CRITICAL)])
    def test_identifier_count_boundary(self, n, expected):
        """critical_identifier_count=5 경계. 4건은 HIGH, 5건은 CRITICAL."""
        verdict, _, _ = decide([det("RRN") for _ in range(n)], 0, TH)
        assert verdict is expected

    @pytest.mark.parametrize("rows,expected", [(9, Verdict.LOW), (10, Verdict.HIGH)])
    def test_row_boundary_high(self, rows, expected):
        """high_rows=10 경계. 성명만 있고 행이 적으면 LOW."""
        verdict, _, _ = decide([det("PERSON", "홍길동")], rows, TH)
        assert verdict is expected

    @pytest.mark.parametrize("rows,expected", [(49, Verdict.HIGH), (50, Verdict.CRITICAL)])
    def test_row_boundary_critical(self, rows, expected):
        verdict, _, _ = decide([det("PERSON", "홍길동")], rows, TH)
        assert verdict is expected

    def test_single_identifier_is_high_not_critical(self):
        """명함 1장이 CRITICAL 이 되면 안 된다 — 이 스캐너의 핵심 설계."""
        verdict, _, _ = decide([det("RRN")], 1, TH)
        assert verdict is Verdict.HIGH

    def test_financial_single_hit_is_medium(self):
        verdict, _, _ = decide([det("ACCOUNT")], 0, TH)
        assert verdict is Verdict.MEDIUM

    @pytest.mark.parametrize("n,expected", [(19, Verdict.LOW), (20, Verdict.MEDIUM)])
    def test_contact_count_boundary(self, n, expected):
        verdict, _, _ = decide([det("PHONE") for _ in range(n)], 0, TH)
        assert verdict is expected

    def test_business_card_is_low(self):
        verdict, _, _ = decide([det("PERSON", "김철수"), det("PHONE")], 1, TH)
        assert verdict is Verdict.LOW


class TestCombinedAxis:
    def _quasi_four(self):
        # 준식별자 4종 — combined_risk 가 HIGH 를 보고하는 조합.
        # 금융·연락처 라벨은 규모 축에서 자체 등급을 만들므로 제외한다.
        return [det("ADDRESS"), det("DT_BIRTH"), det("POSITION"), det("EDUCATION")]

    def test_four_quasi_identifiers_bump_one_level(self):
        base, _, _ = decide(self._quasi_four(), 0, VerdictThresholds(combined_bump=False))
        bumped, _, _ = decide(self._quasi_four(), 0, VerdictThresholds(combined_bump=True))
        assert bumped is not base
        assert bumped is Verdict.MEDIUM and base is Verdict.LOW

    def test_bump_never_lowers(self):
        """결합 축은 올리는 방향으로만 작용한다."""
        detections = [det("RRN") for _ in range(6)]
        verdict, _, _ = decide(detections, 0, VerdictThresholds(combined_bump=True))
        assert verdict is Verdict.CRITICAL

    def test_clean_is_never_bumped(self):
        verdict, _, _ = decide([], 0, VerdictThresholds(combined_bump=True))
        assert verdict is Verdict.CLEAN


class TestIdentifierRows:
    def test_counts_lines_not_detections(self):
        """같은 줄에 RRN 과 성명이 함께 있어도 1행이다 — 세는 건 사람 수에 가깝다."""
        text = "홍길동 880101-1234568\n김철수 900202-2234567\n"
        detections = [
            det("PERSON", "홍길동", text.index("홍길동")),
            det("RRN", "880101-1234568", text.index("880101")),
            det("PERSON", "김철수", text.index("김철수")),
            det("RRN", "900202-2234567", text.index("900202")),
        ]
        assert count_identifier_rows(detections, text) == 2

    def test_non_row_labels_ignored(self):
        text = "문의 010-1111-2222\n"
        assert count_identifier_rows([det("PHONE", "010-1111-2222", 3)], text) == 0

    def test_records_path_counts_records(self):
        records = [{"이름": "홍길동", "번호": "880101-1234568"} for _ in range(5)]
        text = "\n".join("홍길동 880101-1234568" for _ in range(5))
        detections = [det("RRN", "880101-1234568", 0)]
        assert count_identifier_rows(detections, text, records) == 5

    def test_records_fallback_to_lines_when_no_match(self):
        """레코드 매칭이 실패해도 줄 기반으로 폴백해 0 이 되지 않아야 한다."""
        records = [{"col": "무관한 값"}]
        text = "홍길동 880101-1234568"
        detections = [det("RRN", "880101-1234568", 4)]
        assert count_identifier_rows(detections, text, records) == 1
