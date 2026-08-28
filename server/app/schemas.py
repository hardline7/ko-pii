"""수집 API 스키마 — 서버의 1차 방어선.

에이전트는 직원 PC 에서 실행되므로 **신뢰하지 않는다**. 변조된 에이전트가
원문 PII 를 실어 보내더라도 서버에 저장되지 않아야 한다. 그래서 모든 모델이
``extra="forbid"`` 다 — 스키마에 없는 필드가 하나라도 오면 요청 전체를 거절한다.

마스킹 샘플에도 길이 상한을 둔다. 마스커가 처리하지 못한 이상 입력이 통째로
실려 오는 경로를 막기 위해서다.
"""
from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

SCHEMA_VERSION = "ko-pii-scan/1"

#: 마스킹된 샘플의 최대 길이. 어떤 정상 마스킹 결과도 이보다 길지 않다.
MAX_SAMPLE_CHARS = 64
MAX_FINDINGS = 5_000
MAX_UNREADABLE = 5_000
MAX_SAMPLES_PER_FINDING = 40

#: 마스킹 흔적으로 인정하는 문자. 하나도 없으면 원문일 가능성이 높다.
_MASK_MARKERS = ("*", "O", "…", "X")

Verdict = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "CLEAN"]


class Strict(BaseModel):
    """모든 수집 스키마의 기반 — 미지정 필드는 거절."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class AssetIn(Strict):
    hostname: Annotated[str, Field(min_length=1, max_length=253)]
    os: Annotated[str, Field(max_length=200)] = ""
    os_detail: Annotated[str, Field(max_length=300)] = ""
    ip: Annotated[list[Annotated[str, Field(max_length=45)]], Field(max_length=16)] = []
    mac: Annotated[str | None, Field(max_length=32)] = None
    account: Annotated[str, Field(max_length=128)] = ""
    agent_version: Annotated[str, Field(max_length=32)] = ""


class SampleIn(Strict):
    label: Annotated[str, Field(min_length=1, max_length=40)]
    masked: Annotated[str, Field(max_length=MAX_SAMPLE_CHARS)]
    loc: Annotated[str | None, Field(max_length=64)] = None

    @field_validator("masked")
    @classmethod
    def must_look_masked(cls, value: str) -> str:
        """마스킹 흔적이 없는 값은 원문일 수 있으므로 거절한다.

        완벽한 판별은 불가능하지만, 에이전트가 마스킹 단계를 통째로 건너뛴
        회귀는 이 한 줄로 서버에서 잡힌다.
        """
        if value and not any(marker in value for marker in _MASK_MARKERS):
            raise ValueError("masked value carries no masking marker")
        return value


class FindingIn(Strict):
    path: Annotated[str, Field(min_length=1, max_length=4096)]
    path_norm: Annotated[str, Field(max_length=4096)] = ""
    filename: Annotated[str, Field(max_length=512)] = ""
    size: Annotated[int, Field(ge=0)] = 0
    mtime_ns: Annotated[int, Field(ge=0)] = 0
    verdict: Verdict
    combined_risk: Annotated[str, Field(max_length=16)] = "LOW"
    identifier_rows: Annotated[int, Field(ge=0)] = 0
    labels: dict[Annotated[str, Field(max_length=40)], Annotated[int, Field(ge=0)]] = {}
    samples: Annotated[list[SampleIn], Field(max_length=MAX_SAMPLES_PER_FINDING)] = []


class UnreadableIn(Strict):
    path: Annotated[str, Field(min_length=1, max_length=4096)]
    path_norm: Annotated[str, Field(max_length=4096)] = ""
    reason: Annotated[str, Field(max_length=40)]
    detail: Annotated[str, Field(max_length=64)] = ""

    @field_validator("detail")
    @classmethod
    def type_name_only(cls, value: str) -> str:
        """``detail`` 은 예외 *타입명* 이다. 공백이 있으면 메시지가 섞인 것."""
        if " " in value:
            raise ValueError("detail must be an exception type name, not a message")
        return value


class ScanMetaIn(Strict):
    id: Annotated[str, Field(min_length=1, max_length=64)]
    policy_version: Annotated[str, Field(max_length=64)] = ""
    config_fingerprint: Annotated[str, Field(max_length=64)] = ""
    started_at: Annotated[str, Field(max_length=40)] = ""
    finished_at: Annotated[str, Field(max_length=40)] = ""
    files_seen: Annotated[int, Field(ge=0)] = 0
    files_scanned: Annotated[int, Field(ge=0)] = 0
    files_skipped: Annotated[int, Field(ge=0)] = 0
    files_unreadable: Annotated[int, Field(ge=0)] = 0
    bytes_read: Annotated[int, Field(ge=0)] = 0
    skip_breakdown: dict[str, int] = {}
    verdict_breakdown: dict[str, int] = {}
    truncated_findings: Annotated[int, Field(ge=0)] = 0


class ScanSubmission(Strict):
    schema_: Annotated[str, Field(alias="schema")]
    asset: AssetIn
    scan: ScanMetaIn
    findings: Annotated[list[FindingIn], Field(max_length=MAX_FINDINGS)] = []
    unreadable: Annotated[list[UnreadableIn], Field(max_length=MAX_UNREADABLE)] = []

    @field_validator("schema_")
    @classmethod
    def known_schema(cls, value: str) -> str:
        if value != SCHEMA_VERSION:
            raise ValueError(f"unsupported schema: {value}")
        return value


class EnrollRequest(Strict):
    asset: AssetIn


class EnrollResponse(Strict):
    asset_id: str
    enroll_key: str


class ScanAccepted(Strict):
    scan_id: str
    findings_stored: int
    unreadable_stored: int


class PolicyResponse(Strict):
    policy_version: str
    thresholds: dict[str, int | bool]
    extensions: list[str]
