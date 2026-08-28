"""업로드 페이로드 생성 — 중앙 서버로 나가는 유일한 형태.

**설계 원칙: 스키마에 원문 필드를 두지 않는다.**
서버가 개인정보 집적소가 되면 점검 시스템 자체가 심사 지적사항이 된다.
여기서 만들어지는 dict 에는 마스킹된 샘플만 들어가며, 원문 텍스트는 애초에
:class:`~ko_pii.scanner.types.FileFinding` 까지 올라오지 않는다.

경로도 개인정보다 — ``C:\\Users\\hong.gd\\...`` 에는 계정명이 들어 있다.
그래서 원본 경로와 함께 사용자 홈을 ``~`` 로 치환한 ``path_norm`` 을 같이
실어, 서버가 목록 화면에서는 정규화 경로만 보여줄 수 있게 한다.
"""
from __future__ import annotations

import os
import re
from typing import Any

from ko_pii.scanner.types import ScanReport, Verdict

SCHEMA_VERSION = "ko-pii-scan/1"

#: 사용자 홈 경로 패턴 — Windows/macOS/Linux 공통 처리.
_HOME_PATTERNS = (
    re.compile(r"^[A-Za-z]:\\Users\\[^\\]+", re.IGNORECASE),
    re.compile(r"^/Users/[^/]+"),
    re.compile(r"^/home/[^/]+"),
)


def normalize_path(path: str) -> str:
    """사용자 홈 구간을 ``~`` 로 치환. 계정명 노출을 줄인다."""
    for pattern in _HOME_PATTERNS:
        replaced, n = pattern.subn("~", path, count=1)
        if n:
            return replaced
    return path


def build_payload(
    report: ScanReport,
    asset: dict[str, Any],
) -> dict[str, Any]:
    """서버 제출용 dict.

    ``CLEAN`` 파일은 findings 에 넣지 않는다 — 대부분의 파일이 CLEAN 이라
    포함하면 페이로드가 수십 MB 가 되고, 어차피 집계 숫자로 충분하다.
    """
    findings = [
        {
            "path": f.path,
            "path_norm": normalize_path(f.path),
            "filename": os.path.basename(f.path),
            "size": f.size,
            "mtime_ns": f.mtime_ns,
            "verdict": f.verdict.value,
            "combined_risk": f.combined_risk,
            "identifier_rows": f.identifier_rows,
            "labels": dict(f.label_counts),
            "samples": [
                {"label": s.label, "masked": s.masked, "loc": s.loc}
                for s in f.samples
            ],
        }
        for f in report.findings
        if f.verdict != Verdict.CLEAN
    ]
    return {
        "schema": SCHEMA_VERSION,
        "asset": dict(asset),
        "scan": {
            "id": report.scan_id,
            "policy_version": report.policy_version,
            "config_fingerprint": report.config_fingerprint,
            "started_at": report.started_at,
            "finished_at": report.finished_at,
            "files_seen": report.counters.files_seen,
            "files_scanned": report.counters.files_scanned,
            "files_skipped": report.counters.files_skipped,
            "files_unreadable": report.counters.files_unreadable,
            "bytes_read": report.counters.bytes_read,
            "skip_breakdown": dict(report.counters.skip_breakdown),
            "verdict_breakdown": dict(report.counters.verdict_breakdown),
            "truncated_findings": report.truncated_findings,
        },
        "findings": findings,
        "unreadable": [
            {"path": u.path, "path_norm": normalize_path(u.path),
             "reason": u.reason.value, "detail": u.detail}
            for u in report.unreadable
        ],
    }
