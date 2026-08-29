"""계좌번호 — 값이 놓인 *형태* 별 회귀.

계좌번호는 값만 봐서는 다른 숫자와 구분되지 않는 키워드 앵커 라벨이라,
키워드와 값의 위치 관계가 곧 검출 여부다. 문장에서는 값이 먼저 오고
(``... 계좌로 입금``), 명부에서는 머리글이 다른 셀에 있으며, 표를 평문으로
뽑으면 둘 사이에 탭·콤마·따옴표가 낀다.
"""
from __future__ import annotations

import time

import pytest

from ko_pii.patterns.account import detect


def _texts(text: str) -> list[str]:
    return [d.text for d in detect(text)]


class TestSeparators:
    @pytest.mark.parametrize("text", [
        "계좌번호 110-123-456789",
        "계좌번호: 110-123-456789",
        "계좌번호,110-123-456789",
        "계좌번호|110-123-456789",
        "계좌번호\t110-123-456789",
        '"계좌번호": "110-123-456789"',
        "'계좌번호','110-123-456789'",
        "계좌\n110-123-456789",
    ])
    def test_keyword_before(self, text):
        assert _texts(text) == ["110-123-456789"]

    def test_does_not_swallow_the_next_cell(self):
        """구분자를 ``\\s`` 로 두면 탭을 넘어 옆 사람 계좌까지 한 덩어리로
        삼키고, 자릿수 초과로 **둘 다** 미탐이 된다."""
        text = "계좌번호\t110-123-456789\t352-0123-4567-89"
        assert _texts(text) == ["110-123-456789"]


class TestKeywordAfterValue:
    """문장에서는 값이 키워드보다 앞에 온다."""

    @pytest.mark.parametrize("text,expected", [
        ("환급금은 110-123-456789 계좌로 입금하며", "110-123-456789"),
        ("110-123-456789 계좌", "110-123-456789"),
        ("352-0123-4567-89 계좌로 송금 부탁드립니다", "352-0123-4567-89"),
    ])
    def test_detected(self, text, expected):
        assert _texts(text) == [expected]


class TestColumnHeader:
    def test_roster_column(self):
        text = ("성명,주민등록번호,계좌번호\n"
                "김진호,880101-1234568,110-123-456789\n"
                "이하나,950101-2345676,352-0123-4567-89")
        assert _texts(text) == ["110-123-456789", "352-0123-4567-89"]
        [first] = [d for d in detect(text) if d.text == "110-123-456789"]
        assert "column:계좌번호" in first.evidence

    def test_no_duplicate_when_keyword_also_adjacent(self):
        text = ("성명,계좌번호\n"
                "김진호,110-123-456789\n"
                "이하나,352-0123-4567-89")
        assert len(_texts(text)) == len(set(_texts(text)))


class TestNegative:
    @pytest.mark.parametrize("text", [
        "계좌 12345678901234567",              # 17 자리 — 상한 초과
        "품목,수량,단가\n볼펜,100,500\n노트,200,1200",
        "사번,부서\n2019001234,영업1팀\n2020005678,영업2팀",
        "2024-03-15 INFO user=1234567890123 action=login\n"
        "2024-03-15 INFO user=9876543210987 action=logout",
    ])
    def test_not_detected(self, text):
        assert _texts(text) == []


class TestCost:
    """전수 스캔이라 병리적 입력에서 시간이 터지면 스캐너가 멈춘다."""

    @pytest.mark.parametrize("size", [400, 4000])
    def test_no_catastrophic_backtracking(self, size):
        # 겹치는 선택자를 늘어놓은 패턴은 이런 입력에서 지수로 터진다.
        text = "계좌 국민은행" + " " * size + "x" + "1" * size
        start = time.perf_counter()
        list(detect(text))
        assert time.perf_counter() - start < 1.0

    def test_large_roster(self):
        text = ("성명,주민등록번호,계좌번호\n"
                + "김철수,880101-1234568,110-123-456789\n" * 20000)
        start = time.perf_counter()
        assert len(list(detect(text))) == 20000
        assert time.perf_counter() - start < 5.0
