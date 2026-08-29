"""은행 계좌번호 (Bank Account Number) — keyword-anchored.

매칭 anchor (둘 중 하나라도 통과):
1. "계좌" / "계좌번호" / "계좌번" 키워드 직전
2. 한국 은행명 키워드 (농협/신한/국민/우리/하나/카뱅/토스 등) — 숫자 *앞 또는 뒤*

대화체에서 흔한 표기를 모두 커버:
  계좌: 110-123-456789
  계좌번호 1234567890
  신한 110-123-456789           (은행명 앞)
  110-123-456789 농협은행        (은행명 뒤)
  카뱅 3333-12-1234567

Legal basis: 개인정보보호법 제2조; 금융실명거래 및 비밀보장에 관한 법률.
"""
from __future__ import annotations

import bisect
import re
from typing import Iterator

from ko_pii.context.table_columns import iter_column_values
from ko_pii.core.types import DetectionResult, RiskLevel

LABEL = "ACCOUNT"
LEGAL_BASIS = "개인정보보호법 제2조; 금융실명법"
CATEGORY = "일반개인정보"

# 한국 은행·금융기관 키워드 — 정확한 명칭 + 약칭 모두 포함.
# 짧은 약칭 (KB, NH 등) 은 단어 경계 충돌 위험으로 제외.
_BANK_NAMES = (
    # 시중은행 (정식·약칭)
    "국민은행", "신한은행", "우리은행", "하나은행", "기업은행", "IBK",
    "KEB하나은행", "KEB", "KB국민은행", "KB",
    "농협은행", "농협", "NH농협", "NH",
    "수협은행", "수협", "Sh수협",
    "SC제일은행", "제일은행", "씨티은행", "한국씨티", "외환은행", "스탠다드차타드",
    # 인터넷은행
    "카카오뱅크", "카뱅", "카카오페이",
    "토스뱅크", "토스뱅킹", "토스페이",
    "케이뱅크", "K뱅크",
    "네이버페이",
    # 지방은행
    "부산은행", "BNK부산", "대구은행", "DGB대구", "경남은행", "BNK경남",
    "광주은행", "전북은행", "제주은행", "JB제주",
    # 특수은행·기관
    "산업은행", "KDB산업", "수출입은행", "EXIM",
    "한국은행", "BOK",
    "우체국", "우정사업본부", "우정청",
    # 상호금융
    "새마을금고", "MG새마을", "MG", "신협", "신용협동조합",
    "수산업협동조합", "농업협동조합",
    # 일부 약칭/통칭 (한국어 약칭만, 영문 약칭은 단어 경계 충돌 위험으로 별도)
    "국민", "신한", "우리", "하나",
)

# 계좌번호 표기 그 자체. 구분자로 **줄바꿈·탭을 허용하지 않는다** — ``\s`` 를
# 쓰면 ``"계좌번호\t110-123-456789\t352-0123-4567-89"`` 에서 탭을 넘어 두 사람
# 계좌를 한 덩어리로 삼켜 자릿수 초과로 **둘 다 미탐** 이 된다.
# 앞뒤 숫자 경계를 패턴에 박아 둔다. 없으면 17자리 숫자열에서 앞 16자리만
# 잘라내 자릿수 상한을 우회한다.
_NUMBER = (
    r"(?<![0-9])(?:[0-9]+(?:[ \-][0-9]+){1,5}|[0-9]{10,16})(?![0-9])"
)

# 키워드와 값 사이에 낄 수 있는 것: 공백·콜론·표 구분자·따옴표. 명부를
# 평문으로 뽑으면 ``계좌번호,110-...`` / ``"계좌번호": "110-..."`` 처럼 나온다.
# **한 문자 클래스에 한 번의 수량자** 로 쓴다. ``[ \t]*"?[ \t]*:?[ \t]*`` 처럼
# 겹치는 선택자를 늘어놓으면 공백이 긴 줄에서 백트래킹이 폭발한다 (ReDoS).
_GAP = r"[ \t\"'’”“‘:：,|;]{0,8}"

# 은행명 앵커는 "계좌" 앵커보다 **좁게** 잡는다. ``하나``·``우리``·``국민``
# 같은 약칭은 평범한 낱말이자 이름 조각이라("이하나"), 표 구분자·따옴표까지
# 사이에 허용하면 옆 칸의 주민등록번호를 계좌로 읽는다. 앞 글자가 한글이면
# 약칭이 아니라 낱말의 일부다.
_BANK_ALTERNATION = (
    r"(?<![가-힣])(?:" + "|".join(map(re.escape, _BANK_NAMES)) + r")"
)
_BANK_GAP = r"[ \t]*[:：]?[ \t]*"

# anchor 1: "계좌" 키워드가 *직전* 에 (콜론·번호 옵션 허용)
_KEYWORD_PATTERN = re.compile(
    r"계좌[ \t]{0,2}(?:번호|번)?" + _GAP + r"\n?" + _GAP + r"(" + _NUMBER + r")"
)

# anchor 2: "계좌" 키워드가 *뒤* 에. 문장에서는 값이 먼저 온다 —
# "환급금은 110-123-456789 계좌로 입금" 이 대표적이다.
_KEYWORD_AFTER_PATTERN = re.compile(
    r"(" + _NUMBER + r")" + _GAP + r"(?:으로|로)?[ \t]{0,4}계좌"
)

# anchor 3: 은행명이 *앞* 에 (선택적 콜론·공백)
_BANK_BEFORE_PATTERN = re.compile(
    _BANK_ALTERNATION + _BANK_GAP + r"(" + _NUMBER + r")"
)

# anchor 4: 은행명이 *뒤* 에 (숫자 + 공백/콤마 옵션 + 은행명)
_BANK_AFTER_PATTERN = re.compile(
    r"(?<![0-9])"
    r"(" + _NUMBER + r")" + _BANK_GAP + _BANK_ALTERNATION
)


def _normalize_and_check(raw: str) -> str | None:
    """공백/하이픈 제거 후 10~16자리 숫자만 반환."""
    digits = re.sub(r"[\s\-]", "", raw)
    if not digits.isdigit():
        return None
    if not (10 <= len(digits) <= 16):
        return None
    return digits


def _result(
    raw: str,
    start: int,
    evidence: list[str],
    extra: dict[str, object] | None = None,
) -> DetectionResult:
    digits = re.sub(r"[\s\-]", "", raw)
    return DetectionResult(
        label=LABEL, text=raw, start=start, end=start + len(raw),
        risk_level=RiskLevel.HIGH, confidence=0.9,
        evidence=["pattern:account"] + evidence,
        legal_basis=LEGAL_BASIS,
        extra={"digits": digits, "length": len(digits),
               "category": CATEGORY, **(extra or {})},
    )


def detect(text: str) -> Iterator[DetectionResult]:
    # 이미 차지한 구간. 명부 한 장에 계좌가 수만 건일 수 있어 선형 탐색으로
    # 겹침을 보면 O(n²) 가 된다 — 2 만 행 표에서 30 초가 넘었다. 시작 위치로
    # 정렬해 두고 이웃 두 개만 본다.
    starts: list[int] = []
    ends: list[int] = []

    def claim(start: int, raw: str) -> bool:
        end = start + len(raw)
        index = bisect.bisect_right(starts, start)
        if index and ends[index - 1] > start:
            return False
        if index < len(starts) and starts[index] < end:
            return False
        starts.insert(index, start)
        ends.insert(index, end)
        return True

    # 1) 열 머리글 anchor — 명부에서 머리글은 값과 다른 셀에 있다.
    #    ``계좌번호`` 열 아래(또는 옆)의 값은 인접 규칙이 전부 실패한다.
    for value in iter_column_values(text, LABEL):
        if _normalize_and_check(value.text) is None:
            continue
        if not claim(value.start, value.text):
            continue
        yield _result(value.text, value.start,
                      [f"column:{value.header}"], {"header": value.header})

    # 2) "계좌" 키워드 anchor (앞 / 뒤)
    for pattern, position in ((_KEYWORD_PATTERN, "before"),
                              (_KEYWORD_AFTER_PATTERN, "after")):
        for m in pattern.finditer(text):
            raw = m.group(1).rstrip()
            if _normalize_and_check(raw) is None:
                continue
            if not claim(m.start(1), raw):
                continue
            yield _result(raw, m.start(1),
                          ["keyword:계좌", f"position:{position}"])

    # 3) 은행명 anchor (앞 / 뒤)
    for pattern, position in ((_BANK_BEFORE_PATTERN, "before"),
                              (_BANK_AFTER_PATTERN, "after")):
        for m in pattern.finditer(text):
            raw = m.group(1).rstrip()
            if _normalize_and_check(raw) is None:
                continue
            if not claim(m.start(1), raw):
                continue
            whole = m.group(0)
            bank = (whole[:whole.index(raw)] if position == "before"
                    else whole[whole.index(raw) + len(raw):]).strip(": \t\n")
            yield _result(raw, m.start(1),
                          [f"keyword:bank({bank})", f"position:{position}"],
                          {"bank": bank})
