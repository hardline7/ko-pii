# 직원 PC 개인정보 보유현황 반기 점검 시스템 — 구축 계획

사내 PC를 반기 1회 스캔해 개인정보가 담긴 파일을 찾아내고, **원문은 PC 밖으로 내보내지
않은 채** 결과만 중앙 서버로 모아 ISMS-P 증적으로 활용하기 위한 실행 계획.

| 항목 | 확정 내용 |
|---|---|
| 대상 단말 | Windows + macOS |
| 주기 | 반기 1회 (연 2회) |
| 배포 경로 | 기존 자산관리/백신 에이전트 푸시 + 사용자 수동 실행 |
| 중앙 서버 | 신규 구축 (FastAPI + DB + 웹 대시보드), 온프레미스 |
| 전송 범위 | 경로 + 라벨별 건수 + 마스킹 샘플 (원문 미전송) |
| 검출 엔진 | ko-pii 1.15.4 (33종) |

## 목차

1. [지금 소스에 이미 있는 것](#1-지금-소스에-이미-있는-것)
2. [시스템 아키텍처](#2-시스템-아키텍처)
3. [모듈 설계](#3-모듈-설계)
4. [파일 포맷 커버리지](#4-파일-포맷-커버리지)
5. [스캔 파이프라인 상세](#5-스캔-파이프라인-상세)
6. [파일 위험등급 판정](#6-파일-위험등급-판정)
7. [업로드 페이로드와 전송 보안](#7-업로드-페이로드와-전송-보안)
8. [중앙 서버 설계](#8-중앙-서버-설계)
9. [PC 부하 설계](#9-pc-부하-설계)
10. [에이전트 패키징과 배포](#10-에이전트-패키징과-배포)
11. [보안 설계](#11-보안-설계)
12. [테스트 전략](#12-테스트-전략)
13. [착수 전 정리할 것 — 직원 고지](#13-착수-전-정리할-것--직원-고지)
14. [ISMS-P 증적 매핑](#14-isms-p-증적-매핑)
15. [단계별 개발 계획](#15-단계별-개발-계획)
16. [리스크](#16-리스크)
17. [다음 작업](#17-다음-작업)

---

## 1. 지금 소스에 이미 있는 것

새로 만들 것은 **엔진이 아니라, 그 엔진을 직원 PC까지 배달하고 결과를 회수하는 껍데기**다.

| 모듈 | 하는 일 | 스캐너에서의 역할 |
|---|---|---|
| `detect.detect_all(text, include, exclude)` | 33종 PII 검출, 주민·사업자·법인·카드 체크섬 검증, 겹침 해소 | 검출 핵심 — 그대로 사용 |
| `io_/dispatcher.read_text(path)` | hwp · hwpx · docx · xlsx · pdf · csv · txt 텍스트 추출 | 파서 기반 — 포맷 확장 필요 (§4) |
| `io_/dispatcher.read_records(path)` | csv/tsv/xlsx 를 `{header: value}` 행 리스트로 | **행 단위 반복성 산정**에 사용 (§6) |
| `modes/partial.mask_value(label, value)` | `900101-1******` 형태 부분 마스킹 | 업로드 샘플 생성에 정확히 부합 |
| `analytics.score_combined_risk(detections)` | 식별자/준식별자/민감속성 결합 위험도 | 등급 판정의 **결합 축** (§6) |
| `batch.collect_files(inputs, recursive, extensions)` | 디렉토리 재귀 수집 | walker 골격 — 제외정책·증분 추가 |
| `io_/bounded.FileReadPolicy` | 파일 크기·압축률·해제량 상한 (압축폭탄 방어) | PC 부하 통제에 재사용 |
| `reporting/html_report.py` | HTML 리포트 | 직원 본인용 로컬 리포트 |
| `core/types.DetectionResult` | `label / text / start / end / risk_level / confidence` | 파이프라인 공통 통화 |

### 그대로 쓸 수 없는 것

`score_combined_risk` 는 **식별자가 1종이라도 있으면 무조건 CRITICAL** 을 준다. 문서 1건을
가명화할 때는 맞는 판단이지만, PC 전체 스캔에 그대로 쓰면 명함 파일 한 장까지 CRITICAL 이
되어 결과가 무의미해진다. 따라서 파일 등급은 **규모 축(건수·행수)을 주 축으로 삼고, 결합
축은 가산 요소로만** 쓴다 (§6).

---

## 2. 시스템 아키텍처

### 2.1 구성 요소

```
┌─ 직원 PC ───────────────────────────────────────────────────────────┐
│                                                                     │
│  ko-pii-scan (단일 실행파일, Python 임베드)                          │
│    ko_pii.agent    ─ 자산식별 · 고지 · 스케줄 · 업로드 · 오프라인 큐  │
│    ko_pii.scanner  ─ walker · extract · detect · verdict · payload   │
│    ko_pii (기존)   ─ detect_all · io_ · partial · analytics          │
│                                                                     │
│  로컬 상태 (사용자 프로파일 하위, 타 사용자 접근 불가)                 │
│    state.sqlite    ─ 증분 지문 · 체크포인트                          │
│    report.html     ─ 본인용 리포트 (원문 스니펫 포함, 전송 안 함)      │
│    spool/*.json    ─ 업로드 실패분 대기 큐                           │
│    자격증명 저장소  ─ 등록키 (DPAPI / Keychain)                       │
└──────────────────────────┬──────────────────────────────────────────┘
                           │  HTTPS (사내 CA) · 등록키 + HMAC 서명
                           │  전송 본문: 경로 + 건수 + 마스킹 샘플
                           ▼
┌─ 중앙 서버 (업무망 내부) ────────────────────────────────────────────┐
│  FastAPI                                                            │
│    api/ingest    ─ 스키마 강제(extra=forbid) · 서명검증 · rate limit  │
│    api/assets    ─ 자산 인벤토리 · 미실행 자산                        │
│    api/findings  ─ 권한 필터 조회                                    │
│    api/actions   ─ 조치 이행 기록                                    │
│    api/exports   ─ 증적 XLSX/PDF                                     │
│  PostgreSQL (소규모는 SQLite)                                        │
│  web/ 대시보드 · 감사로그 · 보관기간 자동 파기 잡                      │
└─────────────────────────────────────────────────────────────────────┘
```

### 2.2 신뢰 경계

**에이전트는 신뢰하지 않는다.** 직원 PC에서 실행되므로 변조·위조 제출이 가능하다고 전제한다.

| 경계 | 위협 | 방어 |
|---|---|---|
| PC → 서버 | 원문 PII 가 섞여 올라옴 | 서버 Pydantic 스키마 `extra="forbid"`, 샘플 길이·개수 상한 검증 |
| PC → 서버 | 위조 결과 제출 ("깨끗함"으로 조작) | 자산별 등록키 + HMAC 서명. 단 **탐지만 가능하고 방지는 불가** — 실행률·파일수 이상치를 대시보드에서 감시 |
| PC → 서버 | 타 자산 사칭 | 등록키는 자산에 1:1 바인딩, 서버가 hostname 불일치 기록 |
| 서버 내부 | 결과 자체가 표적 | 원문 미보관, 역할별 열람 제한, 전 조회 감사로그, 보관기간 후 파기 |
| 서버 → PC | 정책 배포 채널 악용 | 정책은 임계값 숫자만. 실행 경로·스크립트를 내려보내지 않음 |

### 2.3 데이터 수명

| 데이터 | 위치 | 보관 | 파기 |
|---|---|---|---|
| 원문 스니펫 | PC 로컬 리포트만 | 다음 회차까지 | 다음 스캔 시 덮어씀 / 사용자 삭제 가능 |
| 증분 지문 | PC `state.sqlite` | 무기한 | 정책 변경 시 무효화 |
| 경로 + 건수 + 마스킹 샘플 | 서버 DB | 정책상 보관기간 (예: 3년) | 자동 파기 잡, 파기 이력 기록 |
| 감사로그 | 서버 DB | 보관기간 + α | 별도 정책 |

---

## 3. 모듈 설계

### 3.1 `ko_pii/scanner/` — 스캔 코어 (OS 중립, 순수 로직)

```
ko_pii/scanner/
├── __init__.py         공개 API: scan(), ScanConfig, ScanReport
├── config.py           ScanConfig — 정책 전체. JSON 로드/직렬화, 지문 계산
├── roots.py            OS별 기본 스캔 루트 결정
├── walker.py           트리 순회 + 제외정책 + 확장자·크기 필터
├── extract.py          dispatcher 래퍼 — 성공/실패를 ExtractResult 로 통일
├── verdict.py          FileVerdict 판정 (2축 매트릭스)
├── state.py            지문 캐시 + 체크포인트 (SQLite 한 파일)
├── priority.py         프로세스·I/O 우선순위 강등
├── engine.py           파이프라인 오케스트레이션 + 워커 풀
├── payload.py          업로드 페이로드 빌드 (마스킹 · 샘플 상한)
└── local_report.py     PC 로컬 HTML 리포트 (원문 스니펫 포함)
```

핵심 타입 (`config.py`, `walker.py`, `verdict.py`):

```python
@dataclass(frozen=True)
class VerdictThresholds:
    critical_identifier_count: int = 5     # 체크섬 통과 고유식별정보 건수
    critical_rows: int = 50                # (성명+연락처) 결합 행 수
    high_rows: int = 10
    medium_contact_count: int = 20         # 연락처·이메일 합계
    combined_bump: bool = True             # 준식별자 4종 이상이면 한 단계 가산

@dataclass(frozen=True)
class ScanConfig:
    policy_version: str                    # "2026H2" — 페이로드에 동봉
    roots: tuple[str, ...] = ()            # 비면 roots.default_roots()
    exclude_dirs: tuple[str, ...] = DEFAULT_EXCLUDE_DIRS
    exclude_globs: tuple[str, ...] = ()
    extensions: frozenset[str] = SCAN_EXTENSIONS
    max_file_bytes: int = 100 * 1024 * 1024
    max_text_chars: int = 2_000_000
    file_timeout_s: float = 30.0
    workers: int = 2
    include_labels: tuple[str, ...] | None = None
    exclude_labels: tuple[str, ...] = ("URL", "IP")   # PC 스캔에선 잡음
    thresholds: VerdictThresholds = VerdictThresholds()
    samples_per_label: int = 2
    follow_network_drives: bool = False
    follow_cloud_sync: bool = False

    def fingerprint(self) -> str: ...      # 정책 변경 시 증분 캐시 무효화용

@dataclass(frozen=True)
class FileCandidate:
    path: str
    size: int
    mtime: float
    ext: str

class SkipReason(str, Enum):
    EXCLUDED_DIR = "excluded_dir"
    EXT_NOT_SCANNED = "ext_not_scanned"
    TOO_LARGE = "too_large"
    UNCHANGED = "unchanged"          # 증분 — 지난 회차와 동일
    PERMISSION = "permission"

class UnreadableReason(str, Enum):
    ENCRYPTED = "encrypted"
    DRM = "drm"                      # HWP 배포용 문서 등
    PARSER_MISSING = "parser_missing"
    CORRUPT = "corrupt"
    TIMEOUT = "timeout"
    NO_TEXT_LAYER = "no_text_layer"  # 스캔 PDF
    DECODE_ERROR = "decode_error"

class Verdict(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    CLEAN = "CLEAN"

@dataclass
class Sample:
    label: str
    masked: str                      # partial.mask_value() 결과만
    loc: str | None = None           # "Sheet1!C7" / "p.3" / "line 42"

@dataclass
class FileFinding:
    path: str
    size: int
    mtime: float
    verdict: Verdict
    label_counts: dict[str, int]
    identifier_rows: int             # 식별자가 등장한 행/줄 수
    combined_risk: str               # score_combined_risk 결과 이름
    samples: list[Sample]
    elapsed_s: float

@dataclass
class UnreadableFile:
    path: str
    reason: UnreadableReason
    detail: str = ""                 # 예외 타입명까지만, 내용 금지

@dataclass
class ScanCounters:
    files_seen: int = 0
    files_scanned: int = 0
    files_skipped: int = 0
    files_unreadable: int = 0
    bytes_read: int = 0
    skip_breakdown: dict[str, int] = field(default_factory=dict)

@dataclass
class ScanReport:
    scan_id: str
    started_at: str
    finished_at: str
    policy_version: str
    config_fingerprint: str
    counters: ScanCounters
    findings: list[FileFinding]      # verdict != CLEAN 만
    unreadable: list[UnreadableFile]
```

공개 진입점:

```python
def scan(config: ScanConfig, *, on_progress=None, resume=False) -> ScanReport: ...
```

### 3.2 `ko_pii/agent/` — 단말 에이전트 (OS 의존)

```
ko_pii/agent/
├── __init__.py
├── cli.py           ko-pii-scan 진입점
├── settings.py      서버 URL · 등록키 참조 · 정책 오버라이드 (설치 시 주입)
├── identity.py      자산 식별 — hostname, IP, MAC, OS 버전, 로그인 계정
├── consent.py       최초 실행 고지 화면 + 동의 기록
├── priority.py      OS별 프로세스·I/O 우선순위 강등
├── schedule.py      Task Scheduler / launchd 등록·해제
├── credentials.py   등록키 보관 (DPAPI / Keychain), 평문 파일 저장 금지
├── uploader.py      HTTPS 전송 + HMAC 서명 + 재시도
└── spool.py         오프라인 큐 — 실패분 로컬 보관, 다음 실행 시 재전송
```

CLI 설계:

```
ko-pii-scan                       기본: 스캔 → 로컬 리포트 → 업로드
ko-pii-scan --self-check          자가점검 모드: 로컬 리포트만, 전송 없음
ko-pii-scan --dry-run             대상 파일 수·예상 소요시간만 산출하고 종료
ko-pii-scan --resume              체크포인트에서 재개
ko-pii-scan --report-only PATH    저장된 결과로 리포트만 재생성
ko-pii-scan --register            스케줄 등록 (관리자 권한)
ko-pii-scan --unregister          스케줄 해제
ko-pii-scan --flush-spool         대기 중인 결과만 재전송
```

종료 코드 — 자산관리 에이전트가 실행 결과를 수집할 수 있도록 의미를 고정한다.

| 코드 | 의미 |
|---|---|
| 0 | 정상 완료 (스캔 + 전송) |
| 2 | 스캔 성공, 전송 실패 — 결과는 spool 에 보관 |
| 3 | 권한 부족 (macOS 전체 디스크 접근 미승인 등) — **빈 결과를 성공으로 보고하지 않음** |
| 4 | 설정 오류 (서버 URL·등록키 없음) |
| 5 | 사용자 중단 |

### 3.3 `server/` — 중앙 서버

```
server/
├── app/
│   ├── main.py            FastAPI 앱 · 미들웨어 · 감사로그 훅
│   ├── api/
│   │   ├── ingest.py      POST /api/v1/scans
│   │   ├── policy.py      GET  /api/v1/policy
│   │   ├── assets.py      자산 등록·조회·미실행 목록
│   │   ├── findings.py    검출 조회 (권한 필터)
│   │   ├── actions.py     조치 이행 기록
│   │   └── exports.py     증적 Export
│   ├── models.py          SQLAlchemy ORM
│   ├── schemas.py         Pydantic — model_config = {"extra": "forbid"}
│   ├── auth.py            등록키 · HMAC 검증 · 관리자 세션 · 역할
│   ├── retention.py       보관기간 경과 자동 파기 잡
│   └── audit.py           접근 감사로그
├── web/                   대시보드 (서버 렌더 템플릿)
├── migrations/
└── tests/
```

---

## 4. 파일 포맷 커버리지

요구사항의 "최신 오피스 · HWP · PDF · TXT · CSV"는 대부분 이미 지원된다. 다만 실제 사무
PC에는 구버전 오피스 파일과 압축파일이 아직 많고, 개발자 PC에서는 DB 덤프가 가장 위험하다.

| 포맷 | 상태 | 비고 |
|---|---|---|
| `.txt .md .log` | 지원 | UTF-8 / cp949 자동 감지 |
| `.csv .tsv` | 지원 | 헤더 + 행 단위 정형 추출 |
| `.xlsx` | 지원 | 전 시트 · sharedStrings · 셀 좌표 정렬 |
| `.docx` | 지원 | 본문 + 머리말/꼬리말 + 작성자 메타 |
| `.hwpx` | 지원 | 한컴 OWPML |
| `.hwp` (5.x) | 지원 | OLE 레코드 직접 파싱 (`olefile` 필요) |
| `.pdf` (텍스트) | 지원 | pdfplumber → pypdf 폴백 |
| `.xlsm .docm .xltx` | 라우팅만 | 파서 동일. 확장자 매핑만 추가하면 즉시 동작 |
| `.pptx .pptm` | 지원 | 슬라이드 + 발표자 노트 + 메타 |
| `.doc` | 지원 | FIB → Table 스트림 CLX → **조각표** 파싱. 압축/UTF-16 조각 혼재, 필드코드 제거 |
| `.xls` | 지원 | BIFF8 SST + **CONTINUE 경계 grbit 재해석**, LABEL/RK/NUMBER, 시트명 |
| `.ppt` | 지원 | 컨테이너 재귀 + TextChars/TextBytes/CString 아톰, 발표자 노트 |
| `.zip .egg .jar .alz` | 지원 | 1단계 재귀. 개수·크기·압축률 상한, 경로탈출 차단 |
| `.7z .rar .tar .gz` | 열람불가 분류 | 미지원임을 `parser_missing` 으로 명시 집계 |
| `.eml .msg` | 지원 | 헤더(수신자) + 본문(HTML 태그 제거) + 첨부 재귀 |
| `.json .xml .sql .bak .dump` | 지원 | 스트리밍 + 바이너리 판별 + 잘림 고지 |
| `.hwp` (배포용·암호) | 열람불가 분류 | DRM/암호로 못 읽음 — "깨끗함"으로 처리 금지 |
| `.pdf` (스캔 이미지) | 미확인 분류 | 텍스트 레이어 없음. OCR은 배포 용량 문제로 별도 판단 |
| `.pst .ost` | 선택 | 수 GB급. 크기 초과로 스킵하되 존재 자체를 보고 |
| `.jpg .png` | 범위 외 | OCR 없이는 불가. 2단계 과제로 분리 |

### 4.1 파서 확장 구현 노트

구현 결과는 아래와 같다. 픽스처는 실제 파일을 구할 수 없어 각 명세대로
조립해 만들었다 (`tests/unit/io_/_cfb.py` 가 OLE 복합문서를 직접 쓴다).

| 대상 | 접근 | 난이도 |
|---|---|---|
| `.pptx .pptm` | `docx.py` 를 그대로 본떠 `ppt/slides/slideN.xml` + `notesSlideN.xml` 순회. stdlib `zipfile` + `ElementTree` 만으로 충분 | 낮음 (~80줄) |
| `.xlsm .docm .xltx` | `dispatcher.read_text` 의 확장자 분기와 `SUPPORTED_EXTENSIONS` 에 추가. 내부 구조는 동일 | 매우 낮음 |
| `.xls` (BIFF8) | `xlrd` (구버전 고정) 또는 자체 BIFF 레코드 파서. `SST` 레코드에서 문자열 추출 | 중 |
| `.doc` (Word 97) | `olefile` 로 `WordDocument` 스트림 → FIB 에서 `fcMin/fcMac` 로 텍스트 구간 산출. 이미 `hwp.py` 에서 OLE 다루므로 패턴 재사용 가능 | 상 |
| `.ppt` (PowerPoint 97) | `PowerPoint Document` 스트림의 `TextBytesAtom`/`TextCharsAtom` 레코드 수집 | 상 |
| `.zip .egg` | stdlib `zipfile` + `bounded.FileReadPolicy` 상한. 1단계만 재귀 (중첩 압축은 unreadable 처리) | 낮음 |
| `.alz .7z` | 외부 바이너리 의존 없이는 어려움 — 우선 `unreadable(parser_missing)` 로 집계하고 건수를 보고 판단 | 보류 |
| `.eml` | stdlib `email` 로 파싱, 본문 + 첨부를 재귀 추출 | 낮음 |
| `.msg` | OLE 컴파운드. `__substg1.0_*` 스트림에서 본문·수신자 추출 | 중 |
| `.sql .dump .bak` | 대용량이 많음. 청크 스트리밍으로 읽고 상한 도달 시 부분 검사 후 "부분 스캔" 표시 | 중 |

> **"못 읽은 파일"을 반드시 따로 집계할 것.** 암호·DRM·파손·타임아웃으로 열지 못한 파일을
> 조용히 넘기면 커버리지가 부풀려진다. 인증심사에서 점검 범위를 물었을 때
> "스캔 12만 건 / 열람불가 219건 / 범위 외 8천 건"처럼 답할 수 있어야 한다.
> 열람불가 목록은 담당자 수동 확인 대상으로 별도 트랙에 태운다.

---

## 5. 스캔 파이프라인 상세

### 5.1 단계

```
roots.default_roots()
   │  Windows: 고정 드라이브 열거 (네트워크·이동식 제외)
   │  macOS  : ~/ 및 /Users/Shared, /Volumes 는 정책으로만
   ▼
walker.walk(config) ────────────────► FileCandidate 스트림
   │  제외 디렉토리 · 확장자 · 크기 상한 · 심볼릭 링크 거부
   │  스킵은 사유별로 카운트 (버리지 않음)
   ▼
incremental.is_unchanged(candidate) ─► SkipReason.UNCHANGED 이면 이전 결과 재사용
   ▼
extract.extract(candidate, policy) ──► ExtractResult(text) | Unreadable(reason)
   │  파일당 타임아웃, 텍스트 상한, 파서 예외 → UnreadableReason 매핑
   ▼
detect_all(text, exclude=config.exclude_labels)
   ▼
verdict.decide(detections, records, thresholds) ──► Verdict + label_counts + rows
   ▼
├─ local_report  원문 스니펫 포함 (PC에만)
└─ payload       mask_value() 통과분만
   ▼
checkpoint.commit(every=1000)
```

### 5.2 증분 스캔 — `state.sqlite`

```sql
CREATE TABLE file_fingerprint (
  path            TEXT PRIMARY KEY,
  size            INTEGER NOT NULL,
  mtime_ns        INTEGER NOT NULL,
  config_fp       TEXT NOT NULL,     -- 정책 지문. 바뀌면 전량 무효
  verdict         TEXT NOT NULL,
  label_counts    TEXT NOT NULL,     -- JSON
  identifier_rows INTEGER NOT NULL,
  samples         TEXT NOT NULL,     -- JSON (마스킹된 것만)
  scanned_at      INTEGER NOT NULL
);
CREATE INDEX ix_fp_config ON file_fingerprint(config_fp);
```

재사용 조건: `path` 일치 **AND** `size` 일치 **AND** `mtime_ns` 일치 **AND**
`config_fp` 일치. 하나라도 다르면 재검사한다. 정책(임계값·라벨 집합·파서 버전)이 바뀌면
`config_fp` 가 달라져 자동으로 전량 재스캔된다 — 임계값만 조정하고 결과가 갱신되지 않는
사고를 막는다.

**주의**: 파일 내용이 바뀌어도 `mtime` 을 보존하는 도구가 있다. 반기 1회이므로 회차마다
`config_fp` 에 회차 식별자를 섞어 **첫 회차는 항상 전량 스캔**하고, 증분은 같은 회차 내
재실행(중단 후 재개)에서만 효과를 보게 한다.

### 5.3 체크포인트

```sql
CREATE TABLE checkpoint (
  scan_id      TEXT PRIMARY KEY,
  started_at   TEXT NOT NULL,
  config_fp    TEXT NOT NULL,
  cursor_path  TEXT NOT NULL,   -- 정렬 순서상 마지막으로 완료한 경로
  counters     TEXT NOT NULL    -- JSON
);
```

walker 는 경로를 **정렬된 순서로** 산출하므로 `cursor_path` 이후부터 재개하면 된다.
1,000 파일마다 커밋. 절전·재부팅·강제 종료 후 `--resume` 으로 이어서 진행한다.

### 5.4 워커 모델

- 기본 `workers = max(1, cpu_count // 4)`, 상한 4.
- `multiprocessing.Pool` — 기존 `batch.py` 와 동일 구조. 워커 각각이 시작 시
  `priority.lower_self()` 를 호출해 우선순위를 낮춘다.
- 파일당 타임아웃은 워커 내부 알람이 아니라 **부모의 `apply_async` + `get(timeout)`** 로
  건다. 파서가 무한 루프에 빠져도 워커를 교체해 전체 스캔이 멈추지 않는다.
- 결과는 부모가 순차 수집 → 체크포인트 기록. 증분 DB 쓰기는 부모만 (SQLite 잠금 회피).

---

## 6. 파일 위험등급 판정

"PII 1건이라도 나오면 위험"으로 두면 명함·서명란·본인 정보까지 전부 걸려 결과가 쓸모없어진다.
**규모 축(건수·행수)** 을 주 축으로 하고, **결합 축(`score_combined_risk`)** 은 가산 요소로만
쓴다.

### 6.1 규모 축

| 등급 | 조건 | 성격 |
|---|---|---|
| CRITICAL | 체크섬 통과 고유식별정보 5건 이상, 또는 (성명+연락처) 결합 50행 이상 | 사실상 "개인정보파일". 급여대장·명부·회원 추출본·DB 덤프 |
| HIGH | 고유식별정보 1~4건, 또는 (성명 + 주소/생년월일/연락처) 결합 10행 이상 | 계약서·신청서·이력서. 보유 필요성 확인 후 파기 또는 암호화 |
| MEDIUM | 연락처·이메일 20건 이상, 또는 계좌·카드 1건 이상 | 연락망·참석자 명단·정산 자료 |
| LOW | 소량 연락처·이메일 단건 | 명함·본인 정보·서명란. 통계에만 반영 |
| CLEAN | 검출 없음 | 페이로드에 포함하지 않음 (건수만 집계) |
| UNREADABLE | 암호·DRM·파손·타임아웃·크기 초과 | 등급 미판정. 수동 확인 트랙 |

### 6.2 결합 축 가산

`score_combined_risk` 가 준식별자 **4종 이상 결합**(HIGH)을 보고하면 등급을 한 단계 올린다.
식별자 유무만으로 CRITICAL 을 주는 부분은 **사용하지 않는다** (§1 참고). 등급을 내리는 방향
으로는 절대 작용하지 않는다.

### 6.3 판정 로직

```python
IDENTIFIER_LABELS = frozenset({"RRN", "FRN", "PASSPORT", "DRIVER_LICENSE"})
FINANCIAL_LABELS  = frozenset({"CARD", "ACCOUNT"})
CONTACT_LABELS    = frozenset({"PHONE", "EMAIL"})

def decide(detections, rows, th) -> tuple[Verdict, dict[str, int], int]:
    counts = Counter(d.label for d in detections)
    id_count      = sum(counts[l] for l in IDENTIFIER_LABELS)
    contact_count = sum(counts[l] for l in CONTACT_LABELS)
    fin_count     = sum(counts[l] for l in FINANCIAL_LABELS)

    if id_count >= th.critical_identifier_count or rows >= th.critical_rows:
        v = Verdict.CRITICAL
    elif id_count >= 1 or rows >= th.high_rows:
        v = Verdict.HIGH
    elif contact_count >= th.medium_contact_count or fin_count >= 1:
        v = Verdict.MEDIUM
    elif detections:
        v = Verdict.LOW
    else:
        v = Verdict.CLEAN

    if th.combined_bump and v not in (Verdict.CRITICAL, Verdict.CLEAN):
        report = score_combined_risk(detections)
        if len(report.distinct_quasi) >= 4:
            v = _bump_one_level(v)
    return v, dict(counts), rows
```

### 6.4 행 수(`rows`) 산정

명세서·대장류는 **같은 라벨이 행 단위로 반복**된다. 이것이 "개인정보파일"과 "개인정보가
한두 건 섞인 문서"를 가르는 가장 강한 신호다.

- `.csv .tsv .xlsx` — `read_records()` 로 행을 얻고, **식별자 또는 성명이 들어간 행 수**를 센다.
- 샘플의 위치 표기(`loc`)는 현재 **추출 텍스트 기준 줄 번호**(`line 7`)다. 셀 참조
  (`Sheet1!C7`)까지 내리려면 파서가 셀 좌표를 span 에 실어 올려야 해서 후속 과제로 둔다.
- 그 외 포맷 — 추출 텍스트를 개행으로 나눠 같은 방식으로 센다. 검출 span 의 `start` 를
  줄 오프셋에 대응시켜 판정한다.

### 6.5 임계값 확정 절차

위 숫자는 **초기값이며 확정치가 아니다.** Phase 0 에서 실제 업무문서 50~100건에
정답 라벨(개인정보파일 여부)을 붙여 다음을 측정한 뒤 확정한다.

| 지표 | 목표 |
|---|---|
| CRITICAL 정밀도 | ≥ 0.95 — 담당자가 확인하러 갔을 때 헛걸음이 거의 없어야 함 |
| CRITICAL + HIGH 재현율 | ≥ 0.90 — 진짜 개인정보파일을 놓치지 않아야 함 |
| LOW 이하 비율 | 전체 검출의 대부분 — 잡음이 상위 등급으로 새지 않아야 함 |

정책 버전(`policy_version`)을 페이로드에 동봉해 회차 간 비교 가능성을 유지한다.

---

## 7. 업로드 페이로드와 전송 보안

스키마에 원문 필드를 **아예 두지 않는다.** 서버가 개인정보 집적소가 되면 이 시스템 자체가
심사 지적사항이 된다.

```jsonc
// POST /api/v1/scans
{
  "schema": "ko-pii-scan/1",
  "asset": {
    "hostname": "SEC-NB-0142",   "os": "Windows 11 23H2",
    "ip": ["10.20.30.41"],       "mac": "00:1a:2b:3c:4d:5e",
    "account": "hong.gd",        "agent_version": "1.0.0"
  },
  "scan": {
    "id": "9f2c…", "policy_version": "2026H2", "config_fingerprint": "a13f…",
    "started_at": "2026-09-01T09:12:00+09:00",
    "finished_at": "2026-09-01T11:48:31+09:00",
    "files_seen": 128431, "files_scanned": 41028,
    "files_skipped": 87403, "files_unreadable": 219,
    "skip_breakdown": { "ext_not_scanned": 71204, "too_large": 88, "unchanged": 16111 }
  },
  "findings": [{
    "path": "C:\\Users\\hong.gd\\Documents\\2025_급여대장.xlsx",
    "size": 482133, "mtime": "2025-03-11T14:22:10+09:00",
    "verdict": "CRITICAL", "combined_risk": "CRITICAL", "identifier_rows": 42,
    "labels": { "RRN": 42, "PERSON": 44, "ACCOUNT": 41, "PHONE": 39 },
    "samples": [                  // ← partial.mask_value() 통과분만
      { "label": "RRN",     "masked": "900101-1******", "loc": "line 7" },
      { "label": "ACCOUNT", "masked": "110-***-******" }
    ]
  }],
  "unreadable": [{ "path": "…\\계약서.hwp", "reason": "hwp_drm" }]
}
```

### 7.1 페이로드 규칙

| 규칙 | 이유 |
|---|---|
| 원문 필드 부재 + 서버 `extra="forbid"` | 에이전트가 변조돼도 원문이 저장되지 않음 |
| 샘플은 파일당 라벨별 **2건**까지 | 마스킹 샘플도 대량 집적되면 그 자체로 위험 |
| 샘플 문자열 길이 상한 (예: 64자) | 마스킹 우회 시도 차단 |
| `CLEAN` 파일은 findings 에 넣지 않음 | 페이로드 크기 통제 (건수만 counters 로) |
| findings 개수 상한 (예: 5,000) 초과 시 등급 높은 순 절단 + 절단 사실 명시 | 극단적 PC 방어 |
| `unreadable.detail` 은 예외 **타입명까지만** | 예외 메시지에 파일 내용이 섞여 나오는 사고 방지 |

### 7.2 경로도 개인정보다

`C:\Users\hong.gd\...` 에 계정명이 들어간다. 서버는 원본 경로와 함께 정규화 경로
(`path_norm` — 사용자 홈을 `~` 로 치환)를 저장하고, **목록 화면에는 파일명과 정규화 경로만**
노출한다. 전체 경로 열람은 개인정보보호 담당자 권한이며 조회 시 감사로그를 남긴다.

### 7.3 전송 인증

```
POST /api/v1/scans
X-KPII-Asset:     <asset_id>
X-KPII-Timestamp: 2026-09-01T11:48:33Z
X-KPII-Nonce:     <random 16 bytes, base64>
X-KPII-Signature: HMAC-SHA256(enroll_key, timestamp || nonce || sha256(body))
Content-Type:     application/json
```

- 등록키는 자산 최초 등록 시 서버가 발급, PC 에서는 **OS 자격증명 저장소**에 보관
  (Windows DPAPI / macOS Keychain). 평문 파일 저장 금지.
- **서버는 해시만으로 검증할 수 없다.** HMAC 검증에는 원본 키가 필요하므로,
  서버도 등록키를 마스터 키(AES-GCM)로 봉인해 보관한다. 마스터 키는 환경변수
  /시크릿 저장소에 두며, 없으면 **서버가 기동을 거부**한다 — 조용히 평문으로
  떨어지는 것이 가장 나쁜 실패이기 때문. (`server/app/keystore.py`)
- 서버는 timestamp 허용 오차(예: ±10분) 밖 요청과 nonce 재사용을 거부한다.
- TLS 는 사내 CA. **인증서 검증 비활성화 옵션은 제공하지 않는다.**

### 7.4 오프라인·재시도

전송 실패 시 페이로드를 `spool/` 에 보관하고 종료 코드 2 로 끝낸다. 다음 실행 또는
`--flush-spool` 로 재전송한다. spool 파일도 마스킹된 페이로드이므로 원문을 담지 않는다.
보관 기간 상한(예: 90일)을 두고 초과분은 삭제한다.

---

## 8. 중앙 서버 설계

### 8.1 데이터 모델

| 테이블 | 주요 컬럼 |
|---|---|
| `department` | `id`, `name`, `manager_account` |
| `asset` | `id`, `hostname`, `os`, `mac`, `department_id`, `owner_account`, `enroll_key_hash`, **`enroll_key_sealed`**, `first_seen`, `last_seen`, `active` |
| `scan` | `id`(uuid), `asset_id`, `policy_version`, `config_fingerprint`, `agent_version`, `started_at`, `finished_at`, `files_seen`, `files_scanned`, `files_skipped`, `files_unreadable`, `source_ip`, `received_at`, `half`(예: `2026H2`) |
| `finding` | `id`, `scan_id`, `path`, `path_norm`, `filename`, `size`, `mtime`, `verdict`, `combined_risk`, `identifier_rows` |
| `finding_label` | `finding_id`, `label`, `count` |
| `finding_sample` | `finding_id`, `label`, `masked`, `loc` |
| `unreadable` | `id`, `scan_id`, `path`, `reason` |
| `action` | `id`, `finding_id`, `kind`(DELETE/ENCRYPT/MIGRATE/EXCEPTION), `actor`, `note`, `acted_at`, `verified_scan_id` |
| `audit_log` | `id`, `actor`, `verb`, `target`, `at`, `source_ip` |
| `retention_run` | `id`, `cutoff`, `executed_at`, `deleted_rows` |

`action.verified_scan_id` 가 핵심이다 — **다음 회차 스캔에서 해당 파일이 사라졌는지 확인**한
결과를 연결한다. 이것이 ISMS-P 의 "조치 이행 확인" 증적이 된다.

### 8.2 API

| 메서드 | 경로 | 인증 | 설명 |
|---|---|---|---|
| POST | `/api/v1/assets/enroll` | 부트스트랩 키 | 자산 최초 등록, 등록키 발급 |
| GET | `/api/v1/policy` | 등록키 | 현재 정책 버전·임계값 배포 |
| POST | `/api/v1/scans` | 등록키 + 서명 | 스캔 결과 제출 |
| GET | `/api/v1/assets` | 관리자 | 자산 목록 + 최근 스캔 상태 |
| GET | `/api/v1/assets/pending` | 관리자 | **이번 회차 미실행 자산** |
| GET | `/api/v1/findings` | 역할별 | 필터(부서·등급·회차·라벨) + 페이지 |
| GET | `/api/v1/findings/{id}` | 역할별 | 상세 (전체 경로는 담당자만) |
| POST | `/api/v1/findings/{id}/actions` | 담당자 | 조치 기록 |
| GET | `/api/v1/stats/summary` | 관리자 | 회차 집계 |
| GET | `/api/v1/exports/report.xlsx` | 관리자 | 점검 결과 보고서 |
| GET | `/api/v1/exports/actions.xlsx` | 관리자 | 조치 이행대장 |
| GET | `/api/v1/exports/pending.xlsx` | 관리자 | 미실행 자산 목록 |

### 8.3 권한 모델

| 역할 | 볼 수 있는 범위 | 경로 노출 |
|---|---|---|
| `owner` | 본인 자산만 | 전체 경로 |
| `manager` | 소속 부서 자산 | 파일명 + 정규화 경로 |
| `privacy_officer` | 전사 | 전체 경로 (**조회 시 감사로그**) |
| `auditor` | 전사 통계·증적만 | 경로 비노출 |

### 8.4 대시보드 화면

1. **전사 현황** — 회차 선택, 실행률(제출 자산 / 전체 자산), 등급 분포, 열람불가 건수
2. **부서별** — 부서 단위 위험 상위, 미실행 인원
3. **자산 상세** — 해당 PC 의 findings, 회차 이력
4. **미실행 자산** — 심사에서 가장 먼저 묻는 화면. 사유 입력란 포함
5. **조치 이행 현황** — 등급별 조치율, 미조치 경과일
6. **회차 비교** — 전기 대비 CRITICAL/HIGH 증감

### 8.5 배포

- 온프레미스 업무망. 컨테이너 1개(app) + DB. 소규모(수백 대)는 SQLite 로 시작해도 무방하며,
  스키마는 동일하게 두고 접속 문자열만 교체한다.
- 관리자 화면은 사내 SSO 연동을 전제로 하되, 1차는 로컬 계정 + 강제 2단계로 시작한다.

---

## 9. PC 부하 설계

여기서 실패하면 "PC 느려진다"는 민원으로 프로젝트가 중단된다. 반기 1회이므로 **속도보다
무해함**이 우선이다.

| 항목 | 설계 |
|---|---|
| 프로세스 우선순위 | Windows `IDLE_PRIORITY_CLASS` + `PROCESS_MODE_BACKGROUND_BEGIN`(I/O까지 후순위), macOS `nice 19` + `taskpolicy -b` |
| 워커 수 | `max(1, cpu_count // 4)`, 상한 4 |
| 중단·재개 | 1,000파일마다 체크포인트. 절전·재부팅·강제 종료 후 `--resume`. 즉시 중단 버튼 제공 |
| 증분 | (경로, 크기, mtime, 정책지문) 일치 시 재검사 생략 |
| 상한 | 파일 100MB · 추출 텍스트 200만 자 · 파일당 30초. 초과분은 `unreadable` 로 기록하며 조용히 버리지 않음 |
| 메모리 | 추출 텍스트는 파일 단위로 즉시 폐기. findings 만 누적, 상한 초과 시 디스크 스풀 |
| 실행 시각 | 자산관리 에이전트 배포 시 점심시간·업무 종료 후 창을 지정. 수동 실행은 사용자 선택 |

**기본 제외 경로** — Windows 시스템 폴더 · `Program Files` · 백신 격리소 · 가상디스크 이미지 ·
`node_modules` · `.git` · 브라우저 캐시 · 패키지 캐시(`.venv`, `site-packages`, `.gradle`).
네트워크 드라이브와 클라우드 동기화 폴더는 **기본 제외**하되 정책으로 켤 수 있게 한다 —
켜면 스캔이 서버 파일까지 끌어당겨 소요시간이 폭증한다.

**예상 소요시간** — `--dry-run` 으로 대상 파일 수를 먼저 세고, 파일럿 실측치로 환산해
사용자에게 안내한다. 실측 전 추정치를 공지하지 않는다.

---

## 10. 에이전트 패키징과 배포

### 10.1 빌드

| 항목 | Windows | macOS |
|---|---|---|
| 번들러 | PyInstaller `--onefile` | PyInstaller → `.app` → `pkgbuild` |
| 산출물 | `ko-pii-scan.exe` | `ko-pii-scan.pkg` |
| 서명 | 코드 서명 인증서 (EV 권장) | Developer ID + `notarytool` 공증 |
| 포함 extras | `[file]` (olefile, pdfplumber, pypdf) | 동일 |
| 예상 크기 | 40~60MB (pdfplumber 포함) | 유사 |

**백신 오탐 대응** — 서명 없는 PyInstaller 단일 실행파일은 전 직원 PC에서 차단당하기
쉽다. 코드 서명과 사내 백신 예외 등록을 **Phase 3 완료 조건에 포함**한다.

### 10.2 설정 주입

배포 시 서버 URL·부트스트랩 키를 주입해야 한다. 실행파일에 상수로 박지 않고, 다음 순서로 읽는다.

1. 명령행 인자
2. 환경변수 (`KPII_SERVER_URL`, `KPII_BOOTSTRAP_KEY`)
3. 실행파일과 같은 디렉토리의 `agent.json`
4. OS 표준 설정 경로 (`%ProgramData%\ko-pii\agent.json` / `/Library/Application Support/ko-pii/`)

### 10.3 실행 채널

| 채널 | 방식 | 실행률 관리 |
|---|---|---|
| 자산관리/백신 에이전트 푸시 | 배포 후 무인 실행. 종료 코드로 성공/실패 수집 | 배포 도구 통계 + 서버 제출 기록 대조 |
| 사용자 수동 실행 | 공지·메일로 실행파일 배포 | 서버 `assets/pending` → 부서장 통보 루프 |

두 채널 모두 **자산 인벤토리와 제출 기록을 대조**해 미실행자를 뽑는 것이 관리의 핵심이다.
수동 실행 채널만으로는 실행률이 반드시 떨어지며, 심사에서 바로 드러난다.

### 10.4 macOS 전체 디스크 접근(TCC)

승인 없이 실행하면 사용자 문서 폴더를 읽지 못해 **빈 결과가 "깨끗함"으로 보고된다.**

- MDM 이 있으면 PPPC 프로파일로 사전 승인한다.
- MDM 이 없으면 첫 실행 시 안내 화면을 띄우고, 승인되지 않은 상태면 **종료 코드 3 으로
  실패 처리**한다. 절대 성공으로 보고하지 않는다.
- 에이전트는 시작 시 대표 경로 읽기를 시도해 권한을 자가 진단한다.

---

## 11. 보안 설계

| 영역 | 조치 |
|---|---|
| 원문 비전송 | 페이로드 스키마에 원문 필드 부재 + 서버 `extra="forbid"` + 회귀 테스트(§12) |
| 등록키 보관 | Windows DPAPI / macOS Keychain. 평문 파일 저장 금지 |
| 요청 무결성 | HMAC-SHA256 서명 + timestamp 오차 제한 + nonce 재사용 거부 |
| 전송 | 사내 CA TLS. 검증 비활성화 옵션 미제공 |
| 서버 접근 | 역할 기반(§8.3), 전체 경로 조회는 감사로그 기록 |
| 서버 노출 | 업무망 내부. 인터넷 미노출. 수집 API 는 등록키 없이는 어떤 응답도 주지 않음 |
| 로그 위생 | 서버·에이전트 로그에 경로 전체와 샘플을 남기지 않음. 에러는 해시·사유 코드로 |
| 보관기간 | 회차 결과 보관기간 정책 + 자동 파기 잡 + 파기 이력 |
| 정책 배포 | 서버가 내려보내는 것은 **임계값 숫자와 확장자 목록뿐**. 실행 경로·스크립트 미포함 |

---

## 12. 테스트 전략

| 층 | 대상 |
|---|---|
| 단위 | verdict 임계값 **경계값**(4/5건, 9/10행), 마스킹, 제외정책 매칭, 증분 지문 일치·불일치 |
| 포맷 | 포맷별 합성 fixture — 정상 / 암호 / 파손 / 빈 파일 각각. `UnreadableReason` 매핑 검증 |
| **누출 회귀** | **페이로드 직렬화 결과를 원문 PII 문자열로 전수 검색해 0건 보증** |
| 파이프라인 | 체크포인트 재개 후 결과가 무중단 실행과 동일한지 |
| 서버 | 스키마 거부(추가 필드·긴 샘플), 서명 검증(만료·재사용), 권한 필터 |
| E2E | 샘플 문서를 배치한 가상 PC → 스캔 → 제출 → 대시보드 표출 → Export |
| 성능 | 합성 10만 파일 트리 소요시간·메모리 상한 회귀 |

**누출 회귀 테스트가 이 프로젝트에서 가장 중요한 테스트다.** 합성 PII 를 심은 문서를 스캔한
뒤, 생성된 페이로드 JSON 전체를 원본 문자열(및 하이픈 제거형·공백 삽입형 변형)로 검색해
단 한 건이라도 나오면 실패시킨다. 기존 저장소의 합성 코퍼스를 그대로 재사용할 수 있다.

CI 는 기존 `ci.yml`(pytest · ruff · mypy · 빌드 · 합성 회귀)에 스캐너 테스트를 얹고,
서버는 별도 잡으로 분리한다. 코어 의존성 0개 원칙을 유지하기 위해 **서버 의존성(FastAPI 등)은
`server/` 하위 별도 패키지**로 두고 `ko_pii` 코어에 넣지 않는다.

---

## 13. 착수 전 정리할 것 — 직원 고지

직원 PC 점검은 그 자체가 근로자 개인정보 처리다. 고지 절차 없이 스캔하면 개인정보 보호를 위한
점검이 도리어 지적사항이 된다. 그리고 이 절차 문서가 그대로 ISMS-P 증적이 되므로 준비 비용
대비 이득이 크다.

- **사전 고지** — 목적·대상·범위·수집항목·보관기간·열람권한을 공지 및 취업규칙/내부지침에 반영.
  노사협의회 안건 상정 여부 확인.
- **2단계 진행 권장** — ① *자가점검 기간*(2주): `--self-check` 로 로컬 리포트만 생성, 서버
  전송 없음. 직원이 스스로 정리. ② *본 점검*: 결과 중앙 전송. 적발이 아니라 정리를 목적으로
  하면 저항이 크게 줄고 실행률이 올라간다.
- **개인 폴더 제외 옵션** — 제외 시 "제외했다는 사실"만 기록. 무엇을 숨겼는지는 기록하지 않음.
- **열람권한 최소화** — 본인 / 부서장 / 개인정보보호 담당자. 접근 감사로그 필수.
- **결과 보관기간** — 회차 결과의 보관기간을 정하고 경과 시 자동 파기. 파기 이력도 증적이다.

---

## 14. ISMS-P 증적 매핑

인증기준 번호는 최신 고시본 기준으로 **인증심사 담당자 확인 후 확정**이 필요하다. 아래는
매핑 후보다.

| 인증기준 (후보) | 요구 취지 | 이 시스템이 내는 증적 |
|---|---|---|
| 2.10.6 업무용 단말기기 보안 | 업무용 PC 보호대책 수립·이행 및 주기적 점검 | 반기 점검 계획서·결과보고서·실행률 |
| 3.2.1 개인정보 현황관리 | 개인정보파일 현황 파악·관리 | 자산별 개인정보파일 목록 (CRITICAL·HIGH) |
| 3.4.1 개인정보의 파기 | 보유기간 경과·목적 달성 시 파기 | 조치 이행대장 + `verified_scan_id` 로 확인된 파기 결과 |
| 2.1.3 정보자산 관리 | 자산 식별·분류·책임자 지정 | 자산 인벤토리 · 미실행 자산 추적 |
| 2.7.1 암호정책 적용 | 고유식별정보 암호화 저장 | 평문 저장 적발 건 및 암호화 조치 이력 |
| 개인정보보호법 제29조 / 안전성 확보조치 기준 | 안전조치 의무 | 점검 이력 전체 · 접근 감사로그 |

### 서버가 뽑아야 할 문서

1. 반기 점검 계획서 및 사전 고지문
2. 점검 결과 보고서 — 전사 / 부서별 / 자산별
3. **미실행 자산 목록과 사유** — 심사에서 가장 먼저 묻는 항목
4. 조치 이행대장 — 파일별 조치(삭제 / 암호화 / 시스템 이관) · 담당자 · 일자
5. 재점검 결과 — 조치가 실제로 됐는지 확인 (`action.verified_scan_id`)
6. 전기 대비 추이 — 개선되고 있다는 근거

---

## 15. 단계별 개발 계획

기간은 개발 1명 기준 어림치다. 반기 점검 시점에서 역산해 Phase 0 착수일을 잡아야 한다.

### Phase 0 — 튜닝 기반 (1주)

- [ ] 실제 업무문서 50~100건 수집, 정답 라벨(개인정보파일 여부) 부여
- [ ] `scanner/verdict.py` 최소 구현 + 측정 스크립트
- [ ] CRITICAL 정밀도 / CRITICAL+HIGH 재현율 측정
- [ ] 임계값 확정, `VerdictThresholds` 기본값 반영
- **완료 기준**: 측정치와 확정 임계값이 문서화됨

### Phase 1 — 파서 확장 (2주)

- [ ] `io_/pptx.py` 신규 (슬라이드 + 발표자 노트)
- [ ] `dispatcher` 확장자 라우팅 확대 (`.xlsm .docm .xltx .pptm`)
- [ ] `io_/legacy_ole.py` — `.doc .xls .ppt`
- [ ] `io_/archive.py` — `.zip .egg` 1단계 재귀 (`bounded` 정책 적용)
- [ ] `io_/mail.py` — `.eml`, 가능하면 `.msg`
- [ ] `.json .xml .sql .dump .bak` 스트리밍 라우팅
- [ ] `UnreadableReason` 체계 + 포맷별 예외 매핑
- [ ] 포맷별 fixture 테스트 (정상/암호/파손/빈 파일)
- **완료 기준**: 커버리지 표 갱신, 모든 포맷 테스트 통과

### Phase 2 — 스캐너 코어 (2주)

- [ ] `config.py` `roots.py` `walker.py` — 제외정책·확장자·크기 필터
- [ ] `extract.py` — 타임아웃·상한·unreadable 매핑
- [ ] `verdict.py` — 2축 판정 + 행 수 산정
- [x] `state.py` — SQLite 증분 지문 + 체크포인트 (한 파일에 통합: 별도 파일로 두면 재개 시점에 지문과 커서가 엇갈릴 수 있어 한 트랜잭션으로 묶음)
- [ ] `engine.py` — 워커 풀 + 진행률
- [ ] `payload.py` — 마스킹·샘플 상한·findings 절단
- [ ] `local_report.py` — 본인용 HTML
- [ ] **누출 회귀 테스트** 작성
- **완료 기준**: 테스트 PC 1대 전체 스캔 완주, 재개 동작 검증

### Phase 3 — 에이전트 (2주)

- [ ] `identity.py` `settings.py` `credentials.py`
- [ ] `consent.py` — 고지 화면 + 동의 기록
- [ ] `priority.py` — OS별 우선순위 강등
- [ ] `uploader.py` `spool.py` — 서명·재시도·오프라인 큐
- [ ] `schedule.py` — Task Scheduler / launchd
- [ ] `cli.py` + 종료 코드 체계
- [ ] PyInstaller 빌드 + 코드 서명 + macOS 공증
- [ ] 백신 예외 등록 협의
- [ ] macOS TCC 자가 진단 + 종료 코드 3 처리
- **완료 기준**: Windows·macOS 실행파일 각 1종, 서명 완료, 테스트 PC 무인 실행 성공

### Phase 4 — 중앙 서버 (2주)

- [ ] 데이터 모델 + 마이그레이션
- [ ] `ingest` — 스키마 강제·서명 검증·rate limit
- [ ] `assets` `findings` `actions` API
- [ ] 역할 기반 권한 + 감사로그
- [ ] 대시보드 6개 화면
- [ ] 보관기간 자동 파기 잡
- **완료 기준**: 10대 결과 수집, 대시보드 표출, 권한 필터 테스트 통과

### Phase 5 — 증적 Export (1주)

- [ ] 결과 보고서 XLSX (전사/부서별/자산별 시트)
- [ ] 조치 이행대장 XLSX
- [ ] 미실행 자산 목록 XLSX
- [ ] 회차 비교 시트
- [ ] 계획서·고지문 서식 템플릿
- **완료 기준**: 심사 제출 가능한 서식으로 담당자 확인 완료

### Phase 6 — 파일럿 (2주)

- [ ] 1개 부서 20대 배포
- [ ] 실행률·소요시간·오탐 재측정
- [ ] 임계값 2차 조정, 제외 경로 보완
- [ ] 사용자 피드백 반영
- **완료 기준**: 민원 없이 완주, 측정치 문서화

### Phase 7 — 전사 확대

- [ ] 단계적 배포 (부서 단위)
- [ ] 미실행자 추적 루프 운영
- [ ] 조치 이행 → 재점검 사이클 확립

---

## 16. 리스크

| 리스크 | 구체적으로 | 대응 |
|---|---|---|
| 오탐 폭발 | 사번·제품코드·좌표·전화번호 형식 숫자열이 대량 검출 | Phase 0 없이 전사 배포 금지. 규모 축 등급 판정으로 저위험 잡음 흡수 |
| 미탐 | HWP DRM·스캔 PDF·암호 문서를 "깨끗함"으로 오인 | `UNREADABLE` 별도 트랙 + 수동 확인 절차 명문화 |
| 서버가 새 위험원 | 경로와 마스킹 샘플도 전사 규모로 모이면 표적 | 원문 미전송 · 권한 최소화 · 감사로그 · 보관기간 후 자동 파기 |
| 성능 민원 | 업무시간 스캔으로 PC 체감 저하 | 우선순위 강등 · 유휴시간 실행 · 즉시 중단 버튼 |
| 실행률 미달 | 수동 실행 채널의 고질적 문제. 심사에서 바로 드러남 | 자산 인벤토리 대조 → 미실행자 리포트 → 부서장 통보 루프 |
| macOS 권한 | 전체 디스크 접근(TCC) 미승인 시 빈 결과가 "깨끗함"으로 보고 | MDM 프로파일 사전 승인. 미승인은 종료 코드 3 으로 실패 처리 |
| 백신 오탐 | 서명 없는 실행파일이 전 직원 PC에서 차단 | 코드 서명 + 백신 예외 등록을 Phase 3 완료 조건에 포함 |
| 레거시 파서 지연 | `.doc .ppt` OLE 파싱이 예상보다 오래 걸림 | Phase 1 에서 우선순위 후순위. 미완 시 `unreadable(parser_missing)` 로 집계하고 건수를 보고 판단 |
| 결과 위조 | 변조 에이전트가 "깨끗함" 제출 | 서명으로 완전 차단은 불가. 파일 수·소요시간 이상치를 대시보드에서 감시 |

---

## 17. 구현 현황과 다음 작업

### 구현 완료 (이 저장소에 포함)

| 범위 | 위치 | 상태 |
|---|---|---|
| pptx 파서 + OOXML 확장자 라우팅 | `src/ko_pii/io_/pptx.py`, `dispatcher.py` | 완료 |
| 스캐너 코어 | `src/ko_pii/scanner/` (10개 모듈) | 완료 |
| 단말 에이전트 | `src/ko_pii/agent/` (9개 모듈), `ko-pii-scan` | 완료 |
| 수집 서버 | `server/app/` (FastAPI + SQLAlchemy) | 완료 |
| 구형 오피스 파서 | `io_/doc.py` `io_/xls.py` `io_/ppt.py` | 완료 |
| 압축·메일·덤프 파서 | `io_/archive.py` `io_/mail.py` `io_/dump.py` | 완료 |
| 대시보드 7개 화면 | `server/web/`, `app/api/dashboard.py` | 완료 |
| 증적 Export | `server/app/exports/` (XLSX 3종 + PDF) | 완료 |
| 형태 내성 코퍼스 | `tests/unit/io_/test_format_layout_corpus.py` (294셀 · 17,614건) | 완료 |
| 테스트 | 라이브러리 1902건, 서버 64건 | 완료 |

### 남은 작업

**배포를 막는 것**

1. PyInstaller 빌드·코드 서명·macOS 공증 (Phase 3 잔여). 서명 없는 실행파일은
   SmartScreen/Gatekeeper에 걸려 직원이 실행할 수 없다.
2. Phase 0 임계값 측정 — 실제 업무문서 50~100건에 정답을 붙여 등급 임계값을
   확정한다. `ko-pii-scan --self-check` 로 전송 없이 바로 잴 수 있다.
   **이 숫자가 확정되기 전에는 대시보드·증적의 건수가 확정되지 않는다.**

**운영 전환 전**

3. 파일럿 토큰 → 사내 SSO 교체 (`app/rbac.py`, `app/session.py`)
4. 직원 사전 고지문 확정 (§13) — 점검 근거·범위·보관기간
5. ISMS-P 인증기준 번호(§14) 최신 고시본 대조

**측정 후 판단**

6. `.7z`/`.rar` 압축 — 현재는 열람불가로 집계만 한다. 실제 건수를 보고 결정

### 추가 확인 필요 사항

- 대상 PC 대수와 macOS 비율
- MDM 도입 여부 (macOS TCC 권한 사전 승인에 필요)
- 서버를 둘 망 구간 (업무망 / DMZ)
- 결과 보관기간 정책
- 코드 서명 인증서 보유 여부 (Windows EV / Apple Developer ID)
