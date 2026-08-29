"""성능 회귀 가드 — detect_all 이 입력 길이에 선형이어야(quadratic 재발 방지).

과거 person detector 에 두 개의 O(n²) 가 있었다: (1) co-occurrence boost 가 후보마다
문장 단어를 재순회, (2) _DETERMINISTIC_HINTS 이메일 패턴이 긴 영숫자열에서 백트래킹.
둘 다 닫혔고, 이 테스트가 재발을 잡는다(보수적 상한이라 느린 CI 에서도 안전).
"""
from __future__ import annotations

import time

from ko_pii import detect_all


def _elapsed(text: str) -> float:
    # Measure algorithmic CPU cost rather than scheduler wait. Wall-clock
    # thresholds produce false failures in CPU-quota CI/shared environments.
    start = time.process_time()
    detect_all(text)
    return time.process_time() - start


def test_long_digit_string_is_linear() -> None:
    # 이메일 hint 백트래킹 회귀 시 수십 초가 걸린다 → 2s 상한.
    assert _elapsed("1" * 100_000) < 2.0


def test_name_heavy_text_is_linear() -> None:
    # co-occurrence boost 의 문장-단어 재순회 회귀 시 quadratic.
    assert _elapsed("환경부 김도현 사무관 회의 결과 " * 4_000) < 2.0


def test_scaling_stays_sub_quadratic() -> None:
    # 입력 4배 → 시간이 8배(=2x linear margin) 를 넘으면 quadratic 의심.
    small = _elapsed("김철수 " * 4_000)
    large = _elapsed("김철수 " * 16_000)
    if small > 0.005:  # 측정 잡음 회피
        assert large < small * 8, f"super-linear scaling: {small:.3f}s -> {large:.3f}s"


def test_double_pass_gated_by_alnum_shape() -> None:
    # 원본 재검사(더블패스)는 invisible 제거가 '영숫자 런 모양'을 바꾼 경우만 — 한글/공백
    # 사이 제로폭 떡칠은 모양 불변이라 단일 패스(제로폭 1자 2x DoS 완화).
    from ko_pii.detect import _run_shape
    assert _run_shape("900101 1234567") != _run_shape("9001011234567")  # 영숫자 융합 → 더블
    assert _run_shape("가나다 라마바") == _run_shape("가나다라마바")      # 한글 → 단일
    assert _run_shape("안녕 하세요 반갑") == _run_shape("안녕하세요반갑")


# ── 준선형 회귀 ────────────────────────────────────────────────────
# 겹침 판정을 선형 탐색으로 되돌리면 10 배 입력에서 40~70 배가 된다.
# 준선형이면 10~12 배. 그 사이에 문턱을 둔다.
_SCALE = 10
_MAX_RATIO = 25.0


def _ratio(measure, small: int) -> float:
    base = max(measure(small), 0.002)
    return measure(small * _SCALE) / base


def test_form_field_normalization_is_linear() -> None:
    """칸별 공백 정규화의 겹침 판정이 O(n²) 이면 명부 PDF 한 장에서 터진다.

    실제로 2 만 5 천 칸짜리 입력에 18 초가 걸렸다. 전수 스캔이라 파일 하나의
    이 비용이 그대로 점검 시간이 된다.
    """
    from ko_pii.io_.text_normalizer import normalize_for_detection

    def measure(rows: int) -> float:
        text = "주민등록번호 8 8 0 1 0 1 - 1 2 3 4 5 6 8\n" * rows
        start = time.process_time()
        normalize_for_detection(text)
        return time.process_time() - start

    assert _ratio(measure, 500) < _MAX_RATIO


def test_account_column_scan_is_linear() -> None:
    """명부의 계좌 열 검출도 행 수에 선형이어야 한다."""
    from ko_pii.patterns.account import detect

    def measure(rows: int) -> float:
        text = ("성명,주민등록번호,계좌번호\n"
                + "김철수,880101-1234568,110-123-456789\n" * rows)
        start = time.process_time()
        assert len(list(detect(text))) == rows
        return time.process_time() - start

    assert _ratio(measure, 500) < _MAX_RATIO
