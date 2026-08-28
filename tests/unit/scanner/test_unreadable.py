"""열람 실패 분류 — 못 읽은 파일이 '깨끗함'으로 새지 않아야 한다.

암호·DRM·스캔 PDF 를 조용히 넘기면 "검사했는데 깨끗함"으로 집계돼 점검
커버리지가 부풀려진다. 인증심사에서 점검 범위를 설명할 수 없게 된다.
"""
from __future__ import annotations

import zipfile

import pytest

from ko_pii.scanner import ScanConfig, UnreadableReason, Verdict, scan
from ko_pii.scanner.extract import ExtractFailure, classify_exception, extract


class TestExceptionClassification:
    @pytest.mark.parametrize(
        "exc,expected",
        [
            (PermissionError("denied"), UnreadableReason.PERMISSION),
            (ImportError("no olefile"), UnreadableReason.PARSER_MISSING),
            (TimeoutError(), UnreadableReason.TIMEOUT),
            (zipfile.BadZipFile("bad"), UnreadableReason.CORRUPT),
            (ValueError("file is encrypted"), UnreadableReason.ENCRYPTED),
            (ValueError("암호가 걸린 문서"), UnreadableReason.ENCRYPTED),
            (ValueError("배포용 문서입니다"), UnreadableReason.DRM),
            (ValueError("DRM protected"), UnreadableReason.DRM),
            (ValueError("no text layer"), UnreadableReason.NO_TEXT_LAYER),
            (ValueError("something odd"), UnreadableReason.CORRUPT),
            (KeyboardInterrupt(), UnreadableReason.UNKNOWN),
        ],
    )
    def test_maps_to_reason(self, exc, expected):
        assert classify_exception(exc) is expected

    def test_unicode_decode_error(self):
        exc = UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid")
        assert classify_exception(exc) is UnreadableReason.DECODE_ERROR


class TestExtract:
    def test_corrupt_zip_is_unreadable_not_clean(self, tmp_path):
        p = tmp_path / "broken.docx"
        p.write_bytes(b"PK\x03\x04garbage")
        result = extract(str(p), ScanConfig(policy_version="t"))
        assert isinstance(result, ExtractFailure)
        assert result.reason is UnreadableReason.CORRUPT

    def test_detail_is_exception_type_only(self, tmp_path):
        """예외 메시지에 파일 내용이 섞여 나오는 경로를 막는다."""
        p = tmp_path / "broken.xlsx"
        p.write_bytes(b"PK\x03\x04" + b"880101-1234568" * 10)
        result = extract(str(p), ScanConfig(policy_version="t"))
        assert isinstance(result, ExtractFailure)
        assert result.detail == "BadZipFile"
        assert "880101" not in result.detail

    def test_empty_pdf_is_no_text_layer(self, tmp_path, monkeypatch):
        """텍스트가 0인 PDF 는 스캔 이미지다 — 깨끗함이 아니라 확인 못 함."""
        p = tmp_path / "scan.pdf"
        p.write_bytes(b"%PDF-1.4\n")
        monkeypatch.setattr("ko_pii.io_.read_text", lambda path: "")
        result = extract(str(p), ScanConfig(policy_version="t"))
        assert isinstance(result, ExtractFailure)
        assert result.reason is UnreadableReason.NO_TEXT_LAYER

    def test_empty_txt_is_clean_not_unreadable(self, tmp_path):
        p = tmp_path / "empty.txt"
        p.write_text("   \n", encoding="utf-8")
        result = extract(str(p), ScanConfig(policy_version="t"))
        assert not isinstance(result, ExtractFailure)
        assert result.text == ""

    def test_text_is_truncated_at_limit(self, tmp_path):
        p = tmp_path / "big.txt"
        p.write_text("가" * 500, encoding="utf-8")
        result = extract(str(p), ScanConfig(policy_version="t", max_text_chars=100))
        assert not isinstance(result, ExtractFailure)
        assert len(result.text) == 100 and result.truncated


class TestScanAccounting:
    def test_unreadable_counted_separately_from_clean(self, tmp_path):
        (tmp_path / "clean.txt").write_text("회의는 3시", encoding="utf-8")
        (tmp_path / "broken.docx").write_bytes(b"PK\x03\x04garbage")
        report = scan(
            ScanConfig(policy_version="t", roots=(str(tmp_path),), workers=1),
            lower_priority=False,
        )
        assert report.counters.files_unreadable == 1
        assert report.counters.verdict_breakdown.get(Verdict.CLEAN.value) == 1
        assert report.counters.verdict_breakdown.get(Verdict.UNREADABLE.value) == 1
        assert len(report.unreadable) == 1
        assert report.unreadable[0].path.endswith("broken.docx")

    def test_unreadable_never_becomes_a_finding(self, tmp_path):
        (tmp_path / "broken.xlsx").write_bytes(b"PK\x03\x04garbage")
        report = scan(
            ScanConfig(policy_version="t", roots=(str(tmp_path),), workers=1),
            lower_priority=False,
        )
        assert report.findings == []
        assert len(report.unreadable) == 1
