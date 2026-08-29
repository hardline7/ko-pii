"""스캔 정책 — 무엇을 어디까지 읽고, 어떤 기준으로 등급을 매길지.

정책은 JSON 으로 직렬화되어 중앙 서버가 배포하고, 에이전트가 받아 적용한다.
서버가 내려보내는 것은 *임계값 숫자와 확장자 목록뿐* 이며 실행 경로나 스크립트는
포함하지 않는다 — 정책 배포 채널이 원격 실행 통로가 되지 않도록.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field, replace
from typing import Any

#: 스캔 대상 확장자 기본값.
#: 개발자 PC 의 DB 덤프(.sql/.dump/.bak)가 실무상 최대 위험원이라 기본 포함한다.
SCAN_EXTENSIONS: frozenset[str] = frozenset({
    ".txt", ".md", ".log",
    ".csv", ".tsv",
    ".hwp", ".hwpx",
    ".doc", ".docx", ".docm", ".dotx",
    ".xls", ".xlsx", ".xlsm", ".xltx",
    ".ppt", ".pptx", ".pptm", ".potx",
    ".pdf",
    # 압축 — 안의 문서까지 한 단계 검사한다. 정리한다고 묶어둔 명부가
    # 통째로 빠지는 것을 막는다. 미지원 포맷(.7z/.rar)도 포함하되 파서가
    # parser_missing 으로 알려 열람불가 집계에 남긴다.
    ".zip", ".egg", ".jar", ".alz", ".7z", ".rar",
    # 로컬 저장 메일 — 수신자 목록과 첨부에 명부가 들어 있는 경우가 많다.
    ".eml", ".msg",
    # 구조화 텍스트·DB 덤프. 개발자 PC 의 최대 위험원.
    ".json", ".xml", ".sql", ".dump", ".bak",
})

#: 기본 제외 디렉토리 이름 (경로 세그먼트 단위, 대소문자 무시).
#: 업무 문서가 있을 리 없고 파일 수만 폭증시키는 곳들.
DEFAULT_EXCLUDE_DIRS: tuple[str, ...] = (
    # OS · 프로그램
    "windows", "program files", "program files (x86)", "programdata",
    "$recycle.bin", "system volume information", "recovery",
    "/system", "/library", "/private", "/applications",
    # 개발 · 패키지 캐시
    "node_modules", ".git", ".svn", ".hg", ".venv", "venv", "site-packages",
    "__pycache__", ".gradle", ".m2", ".cargo", ".npm", ".nuget", "target",
    "build", "dist", ".tox", ".mypy_cache", ".pytest_cache",
    # 브라우저 · 앱 캐시
    "cache", "caches", "cache2", "temporary internet files",
    # 백신 격리소 · 가상 디스크
    "quarantine", "virtualbox vms", "vmware", ".docker",
)

#: 클라우드 동기화 폴더 — 켜면 스캔이 서버 파일까지 끌어당겨 소요시간이 폭증한다.
CLOUD_SYNC_DIRS: tuple[str, ...] = (
    "onedrive", "dropbox", "google drive", "googledrive",
    "icloud drive", "com~apple~clouddocs", "naver mybox",
)


@dataclass(frozen=True)
class VerdictThresholds:
    """등급 임계값.

    기본값은 *초기값이며 확정치가 아니다* — Phase 0 에서 실제 업무문서에
    정답 라벨을 붙여 측정한 뒤 확정한다. :func:`ko_pii.scanner.verdict.decide`
    참고.
    """

    critical_identifier_count: int = 5
    critical_rows: int = 50
    high_rows: int = 10
    medium_contact_count: int = 20
    combined_bump: bool = True


@dataclass(frozen=True)
class ScanConfig:
    """스캔 1회의 정책 전체."""

    policy_version: str = "dev"
    roots: tuple[str, ...] = ()
    exclude_dirs: tuple[str, ...] = DEFAULT_EXCLUDE_DIRS
    exclude_globs: tuple[str, ...] = ()
    extensions: frozenset[str] = SCAN_EXTENSIONS
    max_file_bytes: int = 100 * 1024 * 1024
    max_text_chars: int = 2_000_000
    file_timeout_s: float = 30.0
    workers: int = 2
    include_labels: tuple[str, ...] | None = None
    #: URL·IP 는 업무 PC 에서 문서마다 대량 등장하는데 개인 식별과는 거의
    #: 무관해 잡음만 키운다. 기본 제외.
    exclude_labels: tuple[str, ...] = ("URL", "IP")
    thresholds: VerdictThresholds = field(default_factory=VerdictThresholds)
    samples_per_label: int = 2
    max_sample_chars: int = 64
    max_findings: int = 5_000
    follow_network_drives: bool = False
    follow_cloud_sync: bool = False
    follow_symlinks: bool = False

    def __post_init__(self) -> None:
        if self.max_file_bytes < 1:
            raise ValueError("max_file_bytes must be positive")
        if self.max_text_chars < 1:
            raise ValueError("max_text_chars must be positive")
        if self.file_timeout_s <= 0:
            raise ValueError("file_timeout_s must be positive")
        if self.workers < 1:
            raise ValueError("workers must be at least 1")
        if self.samples_per_label < 0:
            raise ValueError("samples_per_label must not be negative")
        if self.max_findings < 1:
            raise ValueError("max_findings must be positive")
        if not self.extensions:
            raise ValueError("extensions must not be empty")
        if any(not e.startswith(".") for e in self.extensions):
            raise ValueError("extensions entries must start with '.'")

    # ── 직렬화 ────────────────────────────────────────────────────
    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["extensions"] = sorted(self.extensions)
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScanConfig":
        data = dict(data)
        if "extensions" in data:
            data["extensions"] = frozenset(data["extensions"])
        for key in ("roots", "exclude_dirs", "exclude_globs", "exclude_labels"):
            if key in data and data[key] is not None:
                data[key] = tuple(data[key])
        if data.get("include_labels") is not None:
            data["include_labels"] = tuple(data["include_labels"])
        if "thresholds" in data and isinstance(data["thresholds"], dict):
            data["thresholds"] = VerdictThresholds(**data["thresholds"])
        known = {f for f in cls.__dataclass_fields__}
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"unknown config keys: {sorted(unknown)}")
        return cls(**data)

    def fingerprint(self) -> str:
        """정책 지문.

        증분 캐시 무효화의 기준이다. 임계값이나 라벨 집합만 바꾸고 재스캔했는데
        예전 등급이 그대로 남아 있는 사고를 막기 위해, 등급 판정에 영향을 주는
        모든 값이 지문에 들어간다. ``roots`` 와 ``workers`` 는 *결과에 영향이
        없으므로* 제외한다 — 실행할 때마다 지문이 바뀌면 증분이 무의미해진다.
        """
        payload = self.to_dict()
        for volatile in ("roots", "workers", "file_timeout_s"):
            payload.pop(volatile, None)
        blob = json.dumps(payload, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]

    def with_cycle(self, cycle: str) -> "ScanConfig":
        """회차 식별자를 정책 버전에 반영해 회차마다 전량 재스캔되게 한다.

        내용이 바뀌어도 mtime 을 보존하는 도구가 있어 증분만으로는 변경을
        놓칠 수 있다. 반기 1회 점검이므로 회차가 바뀌면 지문을 갈아 전량
        재검사하고, 증분은 *같은 회차 내 재실행(중단 후 재개)* 에서만
        효과를 보게 한다.
        """
        return replace(self, policy_version=cycle)
