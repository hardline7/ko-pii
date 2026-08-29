"""포맷 × 레이아웃 × 라벨 재현율 회귀.

직원 PC 점검은 "어떤 값을 찾는가" 만큼 "**어떤 형태로 담겨 있어도** 찾는가"
가 중요하다. 같은 사람 3 명의 같은 7 개 항목을 14 개 포맷 × 6 개 레이아웃
으로 심고, 추출 → 검출 을 거쳐 몇 건이 살아 남는지 센다.

셀 하나가 ``0/3`` 으로 죽는 것은 대개 **패턴이 아니라 추출·정규화** 문제다.
이 테스트가 실제로 잡아낸 것:

* ``.ppt`` 파서가 0x0A 를 지워 항목이 한 줄로 융합 → 이름 전량 미탐
* PDF 줄바꿈 이어붙이기가 이름과 다음 항목 머리글을 융합 → 이름 전량 미탐
* 명부의 ``계좌번호`` 열 값이 머리글과 다른 셀 → 계좌번호 전량 미탐
"""
from __future__ import annotations

import collections
import importlib.util
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _corpus as corpus  # noqa: E402

from ko_pii.detect import detect_all  # noqa: E402
from ko_pii.io_ import read_text  # noqa: E402

#: 검출 대상에서 뺀다 — 코퍼스가 의도적으로 심은 값이 아니다.
_EXCLUDE = ["URL", "IP"]

#: 남아 있는 미탐. **코퍼스 쪽 한계** 라 값을 낮춰 잠가 두고 이유를 적는다.
#: 값은 "이 셀에서 검출돼야 하는 최소 건수".
#:
#: 전부 ``transposed`` × 레코드 포맷(JSON/XML/SQL) 조합이다. 레코드 리스트를
#: 전치하면 **키 자리에 사람 이름이 들어간다** (``{"김진호": "110-123-456789"}``).
#: 항목 머리글이 문서 어디에도 남지 않아 계좌번호·우편번호를 다른 숫자와
#: 가를 근거가 없다. 실제로 존재하지 않는 배치지만, 코퍼스에서 빼기보다
#: 한계를 적어 두는 쪽을 택했다.
KNOWN_GAPS: dict[tuple[str, str, str], int] = {
    ("json", "transposed", "ACCOUNT"): 0,
    ("json", "transposed", "POSTAL_CODE"): 1,
    ("xml", "transposed", "ACCOUNT"): 0,
    ("xml", "transposed", "POSTAL_CODE"): 1,
    # SQL 덤프의 머리글은 주석 한 줄이고, 전치 탓에 그 자리에 사람 이름이
    # 들어간다. "이하나" 는 흔한 낱말("하나")과 겹쳐 이 약한 문맥에서는
    # 점수가 임계값에 못 미친다.
    ("sql", "transposed", "PERSON"): 4,
    ("dump", "transposed", "PERSON"): 4,
    ("bak", "transposed", "PERSON"): 4,
}

#: 전체 재현율 하한. 셀 단위 검사를 통과해도 총량이 무너지면 잡는다.
_MIN_TOTAL_RECALL = 0.998


def _missing_dep(fmt: str) -> str | None:
    for module in corpus.OPTIONAL_DEPS.get(fmt, ()):
        if importlib.util.find_spec(module) is None:
            return module
    return None


def _found(fmt: str, layout: str, tmp_path) -> collections.Counter[str]:
    path = corpus.write(fmt, layout, str(tmp_path / f"{layout}.{fmt}"))
    text = read_text(path)
    return collections.Counter(
        d.label for d in detect_all(text, exclude=_EXCLUDE))


@pytest.mark.parametrize("fmt,layout", corpus.cases())
def test_every_field_survives(fmt, layout, tmp_path):
    missing = _missing_dep(fmt)
    if missing:
        pytest.skip(f"{missing} 미설치")
    found = _found(fmt, layout, tmp_path)
    expected = corpus.expected_counts(layout)
    for label in corpus.FIELDS:
        floor = KNOWN_GAPS.get((fmt, layout, label), expected[label])
        assert found.get(label, 0) >= floor, (
            f"{fmt}/{layout} 의 {label}: {found.get(label, 0)}/{expected[label]} "
            f"(기대 {floor} 이상)"
        )


def test_total_recall(tmp_path):
    expected = found = 0
    for fmt, layout in corpus.cases():
        if _missing_dep(fmt):
            continue
        counts = _found(fmt, layout, tmp_path)
        for label, count in corpus.expected_counts(layout).items():
            expected += count
            found += min(counts.get(label, 0), count)
    assert expected > 0
    recall = found / expected
    assert recall >= _MIN_TOTAL_RECALL, f"전체 재현율 {recall:.3f} ({found}/{expected})"
