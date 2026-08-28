"""직원 PC 개인정보 보유현황 스캐너.

기존 ko-pii 검출 엔진(:func:`ko_pii.detect.detect_all`)과 문서 파서
(:mod:`ko_pii.io_`)를 단말 전수 스캔에 맞게 감싼 계층이다. 단일 문서 가명화와
다른 점 세 가지:

1. **파일 단위 등급 판정** — 검출 건수와 행 반복성으로 "개인정보파일"과
   "개인정보가 한두 건 섞인 문서"를 가른다 (:mod:`ko_pii.scanner.verdict`).
2. **열람 실패의 명시적 분류** — 암호·DRM·스캔 PDF 를 "깨끗함"이 아니라
   ``UNREADABLE`` 로 집계한다. 점검 커버리지를 설명할 수 있어야 하기 때문.
3. **원문 미전송** — 중앙 서버로 나가는 페이로드에는 마스킹된 샘플만 담긴다
   (:mod:`ko_pii.scanner.payload`).

사용::

    from ko_pii.scanner import ScanConfig, scan, build_payload

    config = ScanConfig(policy_version="2026H2", roots=("/home/user/docs",))
    report = scan(config, state_path="state.sqlite")
    payload = build_payload(report, asset={"hostname": "PC-01"})
"""
from ko_pii.scanner.config import (
    CLOUD_SYNC_DIRS,
    DEFAULT_EXCLUDE_DIRS,
    SCAN_EXTENSIONS,
    ScanConfig,
    VerdictThresholds,
)
from ko_pii.scanner.engine import scan, scan_one
from ko_pii.scanner.payload import SCHEMA_VERSION, build_payload, normalize_path
from ko_pii.scanner.state import ScanState
from ko_pii.scanner.types import (
    FileCandidate,
    FileFinding,
    Sample,
    ScanCounters,
    ScanReport,
    SkipReason,
    UnreadableFile,
    UnreadableReason,
    Verdict,
)
from ko_pii.scanner.verdict import count_identifier_rows, decide

__all__ = [
    "ScanConfig",
    "VerdictThresholds",
    "SCAN_EXTENSIONS",
    "DEFAULT_EXCLUDE_DIRS",
    "CLOUD_SYNC_DIRS",
    "scan",
    "scan_one",
    "decide",
    "count_identifier_rows",
    "build_payload",
    "normalize_path",
    "SCHEMA_VERSION",
    "ScanState",
    "ScanReport",
    "ScanCounters",
    "FileCandidate",
    "FileFinding",
    "Sample",
    "SkipReason",
    "UnreadableFile",
    "UnreadableReason",
    "Verdict",
]
