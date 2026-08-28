"""원문 누출 회귀 테스트 — 이 프로젝트에서 가장 중요한 테스트.

중앙 서버로 나가는 페이로드에 원본 PII 가 단 한 글자도 실려서는 안 된다.
서버가 개인정보 집적소가 되면 점검 시스템 자체가 심사 지적사항이 되기 때문.

검사 방식: 합성 PII 를 심은 문서를 스캔한 뒤, 직렬화된 페이로드 *전체* 를
원본 문자열과 그 변형(하이픈 제거·공백 삽입)으로 전수 검색해 0건을 보증한다.
"""
from __future__ import annotations

import json
import re

import pytest

from ko_pii.scanner import ScanConfig, build_payload, scan

#: 체크섬을 통과하는 합성 PII. 실제 인물과 무관하다.
SECRETS = {
    "RRN": "880101-1234568",
    "PHONE": "010-1234-5678",
    "EMAIL": "hong.gildong@example.com",
    "CARD": "4111-1111-1111-1111",
    "ACCOUNT": "110-123-456789",
}


def _variants(value: str) -> set[str]:
    """마스킹 우회 검사를 위한 표기 변형들."""
    digits_only = re.sub(r"\D", "", value)
    out = {value, value.replace("-", ""), value.replace("-", " ")}
    if len(digits_only) >= 6:
        out.add(digits_only)
    return {v for v in out if len(v) >= 6}


@pytest.fixture
def scanned_payload(tmp_path):
    doc = tmp_path / "인사기록.csv"
    doc.write_text(
        "이름,주민등록번호,연락처,이메일,카드번호,계좌번호\n"
        + "\n".join(
            f"홍길동,{SECRETS['RRN']},{SECRETS['PHONE']},{SECRETS['EMAIL']},"
            f"{SECRETS['CARD']},{SECRETS['ACCOUNT']}"
            for _ in range(12)
        ),
        encoding="utf-8",
    )
    config = ScanConfig(policy_version="test", roots=(str(tmp_path),), workers=1)
    report = scan(config, lower_priority=False)
    assert report.findings, "테스트 전제: 검출이 하나는 있어야 한다"
    return build_payload(report, asset={"hostname": "TEST-PC"})


class TestNoRawPiiInPayload:
    def test_no_secret_appears_verbatim(self, scanned_payload):
        blob = json.dumps(scanned_payload, ensure_ascii=False)
        for label, secret in SECRETS.items():
            for variant in _variants(secret):
                assert variant not in blob, (
                    f"{label} 원문이 페이로드에 노출됨: {variant!r}"
                )

    def test_samples_are_masked(self, scanned_payload):
        samples = [
            s for f in scanned_payload["findings"] for s in f["samples"]
        ]
        assert samples, "테스트 전제: 샘플이 하나는 있어야 한다"
        for sample in samples:
            assert "*" in sample["masked"] or "O" in sample["masked"], (
                f"마스킹 흔적이 없는 샘플: {sample!r}"
            )

    def test_schema_has_no_raw_field(self, scanned_payload):
        """스키마에 원문을 담을 자리 자체가 없어야 한다."""
        forbidden = {"text", "raw", "content", "snippet", "excerpt", "body"}

        def walk(node, path="$"):
            if isinstance(node, dict):
                for key, value in node.items():
                    assert key not in forbidden, f"원문 필드 발견: {path}.{key}"
                    walk(value, f"{path}.{key}")
            elif isinstance(node, list):
                for i, value in enumerate(node):
                    walk(value, f"{path}[{i}]")

        walk(scanned_payload)

    def test_sample_count_is_capped(self, tmp_path):
        """마스킹된 값도 대량 집적되면 위험하므로 라벨별 상한이 있어야 한다."""
        doc = tmp_path / "명부.csv"
        doc.write_text(
            "주민등록번호\n" + "\n".join(["880101-1234568"] * 40),
            encoding="utf-8",
        )
        config = ScanConfig(
            policy_version="test", roots=(str(tmp_path),), workers=1,
            samples_per_label=2,
        )
        report = scan(config, lower_priority=False)
        payload = build_payload(report, asset={})
        for finding in payload["findings"]:
            per_label: dict[str, int] = {}
            for sample in finding["samples"]:
                per_label[sample["label"]] = per_label.get(sample["label"], 0) + 1
            assert all(n <= 2 for n in per_label.values()), per_label

    def test_unreadable_detail_carries_no_content(self, tmp_path):
        """예외 메시지에 파일 내용이 섞여 나오는 경로를 막는다."""
        broken = tmp_path / "깨진문서.docx"
        broken.write_bytes(b"PK\x03\x04" + SECRETS["RRN"].encode() * 20)
        config = ScanConfig(policy_version="test", roots=(str(tmp_path),), workers=1)
        report = scan(config, lower_priority=False)
        payload = build_payload(report, asset={})
        blob = json.dumps(payload, ensure_ascii=False)
        assert SECRETS["RRN"] not in blob
        for entry in payload["unreadable"]:
            # detail 은 예외 타입명까지만
            assert " " not in entry["detail"], entry


class TestPathNormalization:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            (r"C:\Users\hong.gd\Documents\a.xlsx", r"~\Documents\a.xlsx"),
            ("/Users/hong.gd/Documents/a.xlsx", "~/Documents/a.xlsx"),
            ("/home/hong.gd/docs/a.txt", "~/docs/a.txt"),
            ("/srv/share/a.txt", "/srv/share/a.txt"),
        ],
    )
    def test_account_name_is_stripped(self, raw, expected):
        from ko_pii.scanner import normalize_path

        assert normalize_path(raw) == expected

    def test_payload_includes_normalized_path(self, scanned_payload):
        for finding in scanned_payload["findings"]:
            assert "path_norm" in finding
