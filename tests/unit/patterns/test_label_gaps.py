"""라벨과 값 사이의 *구분자* 전수 — 키워드 anchor 라벨의 최대 구멍.

계좌번호·우편번호·사번처럼 값만으로는 다른 숫자와 구분되지 않는 라벨은
키워드가 값 옆에 있어야 검출된다. 그런데 문서마다 그 "옆"의 모양이 전부
달라서, 콜론과 공백만 허용하면 나머지가 통째로 미탐이 된다.
"""
from __future__ import annotations

import time

import pytest

from ko_pii.detect import detect_all

#: (라벨, 머리글, 값) — 값은 모두 체크섬 유효.
VALUES = [
    ("RRN", "주민등록번호", "880101-1234568"),
    ("PHONE", "연락처", "010-3211-9502"),
    ("EMAIL", "이메일", "jinho.kim@example.co.kr"),
    ("ADDRESS", "주소", "서울특별시 강남구 테헤란로 152"),
    ("ACCOUNT", "계좌번호", "110-123-456789"),
    ("CARD", "카드번호", "4111-1111-1111-1111"),
    ("BUSINESS_REG", "사업자등록번호", "120-81-47521"),
    ("CORP_REG", "법인등록번호", "110111-0012346"),
    ("FRN", "외국인등록번호", "880101-5234563"),
    ("PASSPORT", "여권번호", "M12345678"),
    ("DRIVER_LICENSE", "운전면허번호", "11-12-345678-01"),
    ("VEHICLE", "차량번호", "23가7384"),
    ("POSTAL_CODE", "우편번호", "12212"),
    ("PERSON", "성명", "김진호"),
    ("EMPLOYEE_ID", "사번", "2019001234"),
    ("MEDICAL_INSURANCE", "건강보험증번호", "1-2345678901"),
]

#: 실제 문서에서 라벨과 값 사이에 오는 것들.
SEPARATORS = [
    ("콜론", "{h}: {v}"),
    ("공백", "{h} {v}"),
    ("전각콜론", "{h}：{v}"),
    ("등호", "{h}={v}"),
    ("괄호", "{h}({v})"),
    ("따옴표", '"{h}": "{v}"'),
    ("작은따옴표", "'{h}','{v}'"),
    ("점선채움", "{h} ............ {v}"),
    ("탭", "{h}\t{v}"),
    ("콤마", "{h},{v}"),
    ("파이프", "{h}|{v}"),
    ("세미콜론", "{h}; {v}"),
    ("화살표", "{h} > {v}"),
    ("대괄호", "{h} [{v}]"),
    ("슬래시", "{h} / {v}"),
    ("줄바꿈", "{h}\n{v}"),
]


@pytest.mark.parametrize("label,header,value", VALUES)
@pytest.mark.parametrize("name,template", SEPARATORS)
def test_value_survives_separator(label, header, value, name, template):
    text = template.format(h=header, v=value)
    found = [d.text for d in detect_all(text) if d.label == label]
    assert found, f"{label} 미탐 ({name}): {text!r}"


class TestNoFalsePositives:
    """간격을 넓힌 대가로 엉뚱한 숫자를 집으면 안 된다."""

    @pytest.mark.parametrize("text", [
        "계좌 관련 문의는 1588-1234 로 주세요",       # 사이에 한글이 낀다
        "우편번호 체계가 바뀐 해는 2015 년이다",
        "사번 체계 개편안 12345 호 검토",
        "계좌번호는 아래 표를 참고. 12345678901",
    ])
    def test_hangul_between_breaks_the_anchor(self, text):
        labels = {d.label for d in detect_all(text)}
        assert not ({"ACCOUNT", "POSTAL_CODE", "EMPLOYEE_ID"} & labels), text

    def test_gap_is_bounded(self):
        """구분자만 아주 길게 이어져도 무한정 따라가지 않는다."""
        text = "계좌번호" + "." * 200 + "110-123-456789"
        assert "ACCOUNT" not in {d.label for d in detect_all(text)}


def test_long_separator_runs_are_cheap():
    """겹치는 선택자를 늘어놓은 패턴은 이런 입력에서 지수로 터진다."""
    text = "계좌번호 우편번호 사번 " + " " * 4000 + "x" + "1" * 4000
    start = time.perf_counter()
    detect_all(text)
    assert time.perf_counter() - start < 3.0
