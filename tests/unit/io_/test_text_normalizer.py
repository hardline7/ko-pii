"""PDF 추출 텍스트 정규화 — 이어붙일 줄과 이어붙이면 안 되는 줄.

PDF 는 줄바꿈이 단순 줄맞춤이라 ``"서울특별\\n시 강남구"`` 를 이어 붙여야
주소가 검출된다. 그런데 **양식의 항목 사이**까지 이어 붙이면
``"성명 김진호"`` 와 ``"주민등록번호 ..."`` 가 ``김진호주민등록번호`` 가 되어
**이름이 통째로 사라진다.** 신청서·이력서에서 가장 흔한 배치다.
"""
from __future__ import annotations

import pytest

from ko_pii.detect import detect_all
from ko_pii.io_.text_normalizer import normalize_for_detection


def _normalized(text: str) -> str:
    return normalize_for_detection(text)[0]


class TestJoinsWrappedWords:
    @pytest.mark.parametrize("text,joined", [
        ("서울특별\n시 강남구 테헤란로 152", "서울특별시"),
        ("경기도 남양주시 화도읍 가곡\n리 11-21", "가곡리"),
    ])
    def test_wrapped_word_is_joined(self, text, joined):
        assert joined in _normalized(text)

    def test_wrapped_address_is_detected(self):
        text = "주소 부산광역시 해운대구 센텀중\n앙로 55"
        labels = {d.label for d in detect_all(_normalized(text))}
        assert "ADDRESS" in labels


class TestStopsAtFieldLabels:
    @pytest.mark.parametrize("label", [
        "주민등록번호", "연락처", "이메일", "주소", "계좌번호", "카드번호",
        "생년월일", "여권번호", "소속",
    ])
    def test_next_field_is_not_glued(self, label):
        text = f"성명 김진호\n{label} 값"
        assert f"김진호{label}" not in _normalized(text)

    def test_name_survives(self):
        text = ("성명: 김진호\n주민등록번호: 880101-1234568\n"
                "연락처: 010-3211-9502")
        labels = {d.label for d in detect_all(_normalized(text))}
        assert "PERSON" in labels

    def test_a_label_followed_by_hangul_is_just_a_sentence(self):
        """``이름을 부르며`` 는 항목 머리글이 아니라 문장 — 이어 붙여야 한다."""
        assert "그의이름을" in _normalized("그의\n이름을 부르며 다가왔다")


class TestStopsAtLabelOnlyLines:
    """세로 배치 양식 — 라벨이 한 줄, 값이 다음 줄."""

    def test_label_line_is_not_glued_to_its_value(self):
        text = "성명\n김진호\n주소\n서울특별시 강남구 테헤란로 152"
        normalized = _normalized(text)
        assert "성명김진호" not in normalized
        labels = {d.label for d in detect_all(normalized)}
        assert {"PERSON", "ADDRESS"} <= labels

    @pytest.mark.parametrize("label", ["성명", "주소", "계좌번호", "여권번호"])
    def test_every_label_line(self, label):
        assert f"{label}값" not in _normalized(f"{label}\n값이어짐")


class TestRecordSeparatorMode:
    def test_table_newlines_are_never_joined(self):
        """명부는 줄바꿈이 레코드 구분자다 — 이으면 모든 이름이 사라진다."""
        text = "성명\n홍길동\n김철수"
        assert normalize_for_detection(text, join_korean_wrap=False)[0] == text
