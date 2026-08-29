import pytest

from ko_pii.core.types import RiskLevel
from ko_pii.patterns.address import detect


def _detect_list(text):
    return list(detect(text))


class TestAddressPositive:
    def test_full_si_gu_road(self):
        results = _detect_list("서울특별시 강남구 테헤란로 123")
        assert len(results) == 1
        r = results[0]
        assert r.label == "ADDRESS"
        assert r.risk_level == RiskLevel.MEDIUM
        assert r.extra["city"] == "서울특별시"
        assert "강남구" in r.extra["districts"]
        assert r.extra["road"] == "테헤란로"
        assert r.extra["building_number"] == "123"

    def test_gu_only_prefix(self):
        results = _detect_list("강남구 역삼로 45")
        assert len(results) == 1
        assert "강남구" in results[0].extra["districts"]

    def test_with_subbuilding_number(self):
        results = _detect_list("강남구 테헤란로 123-45")
        assert len(results) == 1
        assert results[0].extra["building_number"] == "123-45"

    def test_keyword_anchor_without_prefix(self):
        results = _detect_list("주소: 테헤란로 100")
        assert len(results) == 1
        assert results[0].extra["road"] == "테헤란로"

    def test_dae_ro_form(self):
        results = _detect_list("경기도 성남시 분당구 분당대로 88")
        assert len(results) == 1
        assert results[0].extra["road"] == "분당대로"

    def test_gil_form(self):
        results = _detect_list("강남구 봉은사로 1길 10")
        # 봉은사로 1길 — the road token will match "1길" (the alley)
        assert len(results) == 1


class TestAddressNegative:
    def test_road_without_anchor(self):
        # No 시/도/구 prefix and no 주소 keyword
        assert _detect_list("그냥 테헤란로 100 이런 거") == []

    def test_no_building_number(self):
        assert _detect_list("강남구 테헤란로") == []


class TestAddressBuildingDetail:
    """건물명/동·호·층 상세 확장 (도로명+번호 뒤)."""

    def _addr(self, text):
        return [r.text for r in _detect_list(text) if r.label == "ADDRESS"]

    def test_floor_after_number(self):
        assert self._addr("서울특별시 마포구 월드컵북로 396 12층") == [
            "서울특별시 마포구 월드컵북로 396 12층"
        ]

    def test_dong_ho_chain(self):
        assert self._addr("경기도 성남시 분당구 판교역로 235 103동 1502호") == [
            "경기도 성남시 분당구 판교역로 235 103동 1502호"
        ]

    def test_building_name_bridged_to_floor(self):
        # 건물명이 번호와 층 사이에 끼면 양쪽 anchor 로 함께 잡힌다
        assert self._addr("서울특별시 마포구 월드컵북로 396 누리꿈스퀘어 12층") == [
            "서울특별시 마포구 월드컵북로 396 누리꿈스퀘어 12층"
        ]

    def test_building_suffix_tail(self):
        # 브랜드 접미사(스퀘어/래미안 등)로 끝나면 층 없이도 포함
        assert self._addr("서울 강남구 테헤란로 152 강남파이낸스센터") == [
            "강남구 테헤란로 152 강남파이낸스센터"
        ]
        assert self._addr("서울 강남구 테헤란로 152 래미안 30층") == [
            "강남구 테헤란로 152 래미안 30층"
        ]

    def test_unknown_word_not_overextended(self):
        # 접미사도 아니고 뒤에 층도 없으면 확장 안 함
        assert self._addr("서울 강남구 테헤란로 152 본사에서 회의") == [
            "강남구 테헤란로 152"
        ]


class TestLegalDongAnchorConditional:
    """법정동 가제티어 — 강한 anchor 있을 때만 emit (FP 방지)."""

    def _addr(self, text):
        return [r.text for r in _detect_list(text) if r.label == "ADDRESS"]

    def test_legal_dong_with_anchor(self):
        # 희귀 법정동 + 주거 anchor → 검출
        assert "갈월동" in str(self._addr("갈월동으로 이사했어"))

    def test_legal_dong_without_anchor(self):
        # anchor 없으면 단독 동은 emit 안 함
        assert self._addr("애월읍 특산물이 유명하다") == []

    def test_common_word_dong_excluded(self):
        # 일반어 충돌(변동/관리/거리 등)은 가제티어에서 제외 → anchor 있어도 동으로 안 잡힘
        from ko_pii.dictionaries.legal_dongs import is_legal_dong
        assert not is_legal_dong("변동") and not is_legal_dong("관리")

    def test_legal_dongs_populated(self):
        from ko_pii.dictionaries.legal_dongs import legal_dongs
        assert len(legal_dongs()) > 5000


class TestTownshipAndNumberedDong:
    """읍·면 단계와 숫자가 붙은 행정동.

    실제 고객 명부 파일을 넣어 보고서야 드러난 미탐이다. 둘 다 국내에서
    매우 흔한 형태라 빠지면 주소 검출률이 크게 떨어진다.
    """

    def _addr(self, text):
        return [r.text for r in _detect_list(text) if r.label == "ADDRESS"]

    def test_township_then_ri(self):
        """군 지역 주소는 시·군 다음에 읍·면이 한 단계 더 들어간다."""
        assert self._addr("경기도 남양주시 화도읍 가곡리 11-21") == [
            "경기도 남양주시 화도읍 가곡리 11-21"
        ]

    def test_township_then_road(self):
        """읍·면 + 도로명. 읍을 못 넘으면 매치가 도로명부터 시작해
        시·도 prefix 가 사라지고 anchor 검증에서 탈락한다."""
        assert self._addr("경기도 남양주시 화도읍 마석우로 32") == [
            "경기도 남양주시 화도읍 마석우로 32"
        ]

    def test_myeon_then_ri(self):
        assert "예락리" in str(self._addr("전라남도 해남군 문내면 예락리 123"))

    def test_township_alone_still_works(self):
        """읍·면이 마지막 단계인 주소도 그대로 검출돼야 한다."""
        assert "화도읍" in str(self._addr("경기도 남양주시 화도읍 512"))

    @pytest.mark.parametrize("text,expected", [
        ("서울시 강남구 역삼2동 343-1", "역삼2동"),
        ("서울특별시 관악구 신림7동 12-3", "신림7동"),
        ("부산광역시 해운대구 우제1동 100-2", "우제1동"),
        ("서울특별시 강서구 화곡8동 55", "화곡8동"),
    ])
    def test_numbered_administrative_dong(self, text, expected):
        """행정동에는 숫자가 붙는다 — 서울만 해도 수백 개다."""
        assert expected in str(self._addr(text))

    def test_plain_dong_unchanged(self):
        assert self._addr("서울시 강남구 역삼동 343-1") == [
            "서울시 강남구 역삼동 343-1"
        ]

    @pytest.mark.parametrize("text", [
        "롯데아파트 10동 502호",      # 동·호수 — 주소 구성요소 아님
        "회의는 3동 회의실에서",
        "제품 2동 생산라인 점검",
        "행사 3면 광고 게재",
        "책 12면 참조",
        "이번 분기 2리 감소",
    ])
    def test_no_false_positive_from_digits(self, text):
        """숫자 허용이 동·호수나 일반어를 주소로 만들면 안 된다."""
        assert self._addr(text) == []

    def test_three_digit_building_unit_not_matched(self):
        """'103동' 같은 3자리는 동·호수라 자릿수 상한으로 배제한다."""
        assert self._addr("래미안 103동 1202호") == []
