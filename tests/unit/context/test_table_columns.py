"""표 구조 복원 — 머리글이 값과 다른 셀에 있을 때.

명부는 국내 PC 에서 가장 흔한 개인정보 파일인데, 평문으로 뽑으면 머리글
(``계좌번호``)과 값(``110-123-456789``)이 줄바꿈과 여러 셀만큼 떨어진다.
키워드 인접 규칙이 전부 실패하는 자리라 여기서 막히면 계좌번호가 통째로
빠진다.
"""
from __future__ import annotations

import time

import pytest

from ko_pii.context.table_columns import iter_column_values


def _values(text: str, label: str = "ACCOUNT") -> list[str]:
    return [v.text for v in iter_column_values(text, label)]


class TestColumnOrientation:
    """머리글 행 + 데이터 행."""

    def test_tab_table(self):
        text = ("성명\t주민등록번호\t계좌번호\n"
                "김진호\t880101-1234568\t110-123-456789\n"
                "이하나\t950101-2345676\t352-0123-4567-89")
        assert _values(text) == ["110-123-456789", "352-0123-4567-89"]

    def test_csv_table(self):
        text = ("성명,연락처,계좌번호\n"
                "김진호,010-3211-9502,110-123-456789\n"
                "이하나,010-3820-0090,352-0123-4567-89")
        assert _values(text) == ["110-123-456789", "352-0123-4567-89"]

    def test_offsets_point_at_the_value(self):
        text = '성명,계좌번호\n"김진호","110-123-456789"'
        [value] = list(iter_column_values(text, "ACCOUNT"))
        assert text[value.start:value.end] == "110-123-456789"
        assert value.header == "계좌번호"

    def test_trailing_delimiter_does_not_end_the_table(self):
        """SQL 덤프의 ``(...),`` 는 줄 끝에 빈 칸을 하나 더 만든다."""
        text = ("-- columns: '성명','연락처','계좌번호'\n"
                "('김진호','010-3211-9502','110-123-456789'),\n"
                "('이하나','010-3820-0090','352-0123-4567-89'),")
        assert _values(text) == ["110-123-456789", "352-0123-4567-89"]

    def test_other_labels(self):
        text = "성명,주소,연락처\n김진호,서울시 강남구,010-3211-9502"
        assert _values(text, "ADDRESS") == ["서울시 강남구"]
        assert _values(text, "PERSON") == ["김진호"]


    def test_crlf_does_not_hide_the_last_column(self):
        """CRLF 로 저장된 CSV 는 **마지막 열 머리글에만** ``\r`` 이 남는다.

        벗겨내지 않으면 그 열의 머리글만 사전 조회에 실패해 명부의 끝 열이
        통째로 미탐이 된다 — 조용해서 더 나쁜 구멍이다.
        """
        text = ("성명,연락처,계좌번호\r\n"
                "김진호,010-3211-9502,110-123-456789\r\n")
        assert _values(text) == ["110-123-456789"]

    def test_row_with_omitted_trailing_cells(self):
        """스프레드시트 리더는 줄 끝의 빈 칸을 생략한다 — 미기재 항목이 뒤쪽
        열에 있으면 표가 여기서 끊긴 것으로 오판했다."""
        text = ("성명\t연락처\t계좌번호\t비고\n"
                "김진호\t010-3211-9502\t110-123-456789\n"
                "이하나\t010-3820-0090\t352-0123-4567-89\t재직")
        assert _values(text) == ["110-123-456789", "352-0123-4567-89"]

    def test_title_rows_above_the_header(self):
        text = ("2026년 상반기 대상자 명부\n"
                "작성일 2026-08-29\n"
                "성명,연락처,계좌번호\n"
                "김진호,010-3211-9502,110-123-456789")
        assert _values(text) == ["110-123-456789"]

    def test_two_tables_in_one_file(self):
        text = ("성명,연락처,계좌번호\n"
                "김진호,010-3211-9502,110-123-456789\n"
                "성명,연락처,계좌번호\n"
                "이하나,010-3820-0090,352-0123-4567-89")
        assert _values(text) == ["110-123-456789", "352-0123-4567-89"]

    def test_unrecognized_columns_do_not_shift_the_index(self):
        text = ("연번,성명,계좌번호,비고\n"
                "1,김진호,110-123-456789,재직\n"
                "2,이하나,352-0123-4567-89,휴직")
        assert _values(text) == ["110-123-456789", "352-0123-4567-89"]


class TestRowOrientation:
    """첫 칸이 머리글, 나머지가 값 — 카드형 양식."""

    def test_transposed(self):
        text = ("성명,김진호,이하나\n"
                "연락처,010-3211-9502,010-3820-0090\n"
                "계좌번호,110-123-456789,352-0123-4567-89")
        assert _values(text) == ["110-123-456789", "352-0123-4567-89"]


class TestNegative:
    """표가 아니거나 계좌 열이 아니면 아무것도 내지 않는다."""

    @pytest.mark.parametrize("text", [
        "품목,수량,단가\n볼펜,100,500\n노트,200,1200",
        "계정과목,차변,대변\n현금,1000000,0",
        "주문번호,상품코드\n2024031500123,AB-1234\n2024031500124,AB-1235",
        "오늘은 계좌, 카드 얘기를 했다\n내일은 다른 얘기, 다른 주제",
        "가나다,라마바\n사아자,차카타",
        "계좌번호,110-123-456789",          # 한 줄 — 표로 보지 않는다
    ])
    def test_no_false_columns(self, text):
        assert _values(text) == []

    def test_single_recognized_header_is_not_a_table(self):
        """머리글 하나로 표를 인정하면 평범한 문서가 전부 표가 된다."""
        assert _values("계좌번호,비고\n110-123-456789,없음\n352-0123-4567-89,없음") == []

    def test_repeated_header_row_is_not_a_value(self):
        text = ("성명,연락처,계좌번호\n"
                "김진호,010-3211-9502,110-123-456789\n"
                "성명,연락처,계좌번호\n"
                "이하나,010-3820-0090,352-0123-4567-89")
        assert "계좌번호" not in _values(text)


def test_large_table_stays_fast():
    """전수 스캔이라 큰 명부 한 장에서 시간이 터지면 안 된다."""
    text = "성명,주민등록번호,계좌번호\n" + "김철수,880101-1234568,110-123-456789\n" * 20000
    start = time.perf_counter()
    count = sum(1 for _ in iter_column_values(text, "ACCOUNT"))
    assert count == 20000
    assert time.perf_counter() - start < 5.0
