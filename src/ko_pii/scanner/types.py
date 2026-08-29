"""스캐너 공통 데이터 타입.

파이프라인 전 단계가 이 타입들만 주고받는다. 특히 :class:`Sample` 은
*마스킹된 값만* 담도록 생성자에서 강제한다 — 원문이 중앙 서버로 새 나가는
경로를 타입 수준에서 하나 줄이기 위한 것.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Verdict(str, Enum):
    """파일 단위 위험등급.

    ``CLEAN`` 은 검출 0건, ``UNREADABLE`` 은 열지 못해 *판정 불가* 다.
    둘을 구분하지 않으면 못 읽은 파일이 "깨끗함"으로 집계돼 점검 커버리지가
    부풀려진다.
    """

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    CLEAN = "CLEAN"
    UNREADABLE = "UNREADABLE"


#: 낮음 → 높음. 등급 가산(bump) 시 인덱스 이동에 사용.
VERDICT_ORDER: tuple[Verdict, ...] = (
    Verdict.CLEAN,
    Verdict.LOW,
    Verdict.MEDIUM,
    Verdict.HIGH,
    Verdict.CRITICAL,
)


class SkipReason(str, Enum):
    """스캔하지 않은 사유. 버리지 않고 사유별로 집계한다."""

    EXCLUDED_DIR = "excluded_dir"
    EXCLUDED_GLOB = "excluded_glob"
    EXT_NOT_SCANNED = "ext_not_scanned"
    TOO_LARGE = "too_large"
    UNCHANGED = "unchanged"
    SYMLINK = "symlink"
    PERMISSION = "permission"


class UnreadableReason(str, Enum):
    """열지 못한 사유. 담당자 수동 확인 트랙으로 넘어간다."""

    ENCRYPTED = "encrypted"
    DRM = "drm"
    PARSER_MISSING = "parser_missing"
    CORRUPT = "corrupt"
    TIMEOUT = "timeout"
    NO_TEXT_LAYER = "no_text_layer"
    DECODE_ERROR = "decode_error"
    #: 텍스트가 아닌 바이너리(예: SQL Server .bak). 손상된 것이 아니라
    #: 애초에 텍스트로 읽을 수 없는 형식이라 구분해 집계한다.
    BINARY_CONTENT = "binary_content"
    PERMISSION = "permission"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class FileCandidate:
    """walker 가 산출하는 스캔 후보."""

    path: str
    size: int
    mtime_ns: int
    ext: str


@dataclass(frozen=True)
class Sample:
    """중앙 서버로 올라가는 검출 샘플 — *마스킹된 값만* 담는다.

    ``masked`` 에 원문이 그대로 들어오는 실수를 막기 위해 생성은
    :meth:`from_detection` 를 통하도록 한다.
    """

    label: str
    masked: str
    loc: str | None = None

    @classmethod
    def from_detection(cls, label: str, raw: str, loc: str | None = None) -> "Sample":
        from ko_pii.modes.partial import mask_value

        return cls(label=label, masked=mask_value(label, raw), loc=loc)


@dataclass(frozen=True)
class UnreadableFile:
    """열람 실패 기록.

    ``detail`` 에는 예외 *타입명까지만* 담는다 — 예외 메시지에 파일 내용이
    섞여 나오는 사고를 막기 위함.
    """

    path: str
    reason: UnreadableReason
    detail: str = ""


@dataclass
class FileFinding:
    """검출된 파일 1건."""

    path: str
    size: int
    mtime_ns: int
    verdict: Verdict
    label_counts: dict[str, int] = field(default_factory=dict)
    identifier_rows: int = 0
    combined_risk: str = "LOW"
    samples: list[Sample] = field(default_factory=list)
    elapsed_s: float = 0.0


@dataclass
class ScanCounters:
    files_seen: int = 0
    files_scanned: int = 0
    files_skipped: int = 0
    files_unreadable: int = 0
    bytes_read: int = 0
    skip_breakdown: dict[str, int] = field(default_factory=dict)
    verdict_breakdown: dict[str, int] = field(default_factory=dict)

    def note_skip(self, reason: SkipReason) -> None:
        self.files_skipped += 1
        self.skip_breakdown[reason.value] = self.skip_breakdown.get(reason.value, 0) + 1

    def note_verdict(self, verdict: Verdict) -> None:
        self.verdict_breakdown[verdict.value] = (
            self.verdict_breakdown.get(verdict.value, 0) + 1
        )


@dataclass
class ScanReport:
    """스캔 1회의 결과 전체. 페이로드·리포트 양쪽의 입력."""

    scan_id: str
    started_at: str
    finished_at: str
    policy_version: str
    config_fingerprint: str
    counters: ScanCounters = field(default_factory=ScanCounters)
    findings: list[FileFinding] = field(default_factory=list)
    unreadable: list[UnreadableFile] = field(default_factory=list)
    truncated_findings: int = 0
