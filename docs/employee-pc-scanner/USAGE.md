# 직원 PC 점검 — 사용 안내

계획서는 [`PLAN.md`](PLAN.md). 이 문서는 **구현된 것을 실제로 돌리는 방법**이다.

## 1. 에이전트 (`ko-pii-scan`)

```bash
pip install -e ".[file]"        # HWP·PDF 파서 포함
```

### 자가점검 — 서버 없이, 본인 PC 에서만

```bash
ko-pii-scan --self-check
```

- 검사 결과가 `report.html` 로 저장되고 **아무것도 전송하지 않는다.**
- 본 점검 2주 전 자가점검 기간에 이 모드를 쓴다. 직원이 스스로 정리할 기회를
  먼저 주면 저항이 줄고 실행률이 올라간다.

### 소요시간 가늠

```bash
ko-pii-scan --dry-run
```

대상 파일 수와 용량만 세고 끝난다. 전사 공지 전에 실제 소요시간을 재기 위한 것.

### 본 점검 (결과 전송)

```bash
export KPII_SERVER_URL=https://scan.example.internal
export KPII_BOOTSTRAP_KEY=<배포 시 주입>
ko-pii-scan
```

### 그 밖에

| 명령 | 하는 일 |
|---|---|
| `ko-pii-scan --resume` | 중단된 지점부터 이어서 |
| `ko-pii-scan --flush-spool` | 전송 못 한 결과만 재전송 |
| `ko-pii-scan --register` | 반기 점검 스케줄 등록 (관리자 권한) |
| `ko-pii-scan --root PATH` | 특정 경로만 검사 |

### 종료 코드

자산관리 에이전트가 무인 실행 결과를 수집할 때 이 값으로 성패를 판단한다.

| 코드 | 의미 |
|---|---|
| 0 | 정상 완료 |
| 2 | 스캔 성공, 전송 실패 (결과는 로컬 보관, 다음 실행 때 재전송) |
| 3 | **권한 부족** — macOS 전체 디스크 접근 미승인 등 |
| 4 | 설정 오류 |
| 5 | 사용자 중단 |

> **코드 3 을 성공으로 처리하면 안 된다.** macOS 에서 권한이 없으면 문서 폴더가
> 통째로 비어 보이는데, 이를 0 으로 보고하면 "검사했더니 깨끗함"이 되어 버린다.

## 2. 수집 서버

```bash
pip install -e ".[scan-server]"

export KPII_BOOTSTRAP_KEY=<자산 등록용 공유 비밀>
export KPII_MASTER_KEY=<등록키 봉인용 마스터 키>
export KPII_OPERATOR_PASSWORD=<대시보드 로그인 비밀번호>   # 파일럿 전용
export KPII_DB_URL=sqlite:///./ko-pii-scan.sqlite   # 규모가 커지면 postgresql://

# 운영에서는 사내 디렉터리 인증을 쓴다 (아래 "사내 디렉터리(LDAP) 인증" 참고)
# set -a && . server/.env && set +a

uvicorn --app-dir server --factory app.main:create_app --host 0.0.0.0 --port 8000
```

`KPII_BOOTSTRAP_KEY` 와 `KPII_MASTER_KEY` 가 없으면 **서버가 기동을 거부한다.**
마스터 키 없이 뜨면 등록키를 안전하게 보관할 수 없는데, 그 상태로 조용히 도는
것이 가장 나쁜 실패다. `KPII_OPERATOR_PASSWORD` 를 비워 두면 서버는 뜨지만
**대시보드 로그인이 아무 값으로도 되지 않는다** — 화면이 무인증으로 열리는
것보다 낫기 때문이다.

### 주요 엔드포인트

| 메서드 | 경로 | 인증 |
|---|---|---|
| POST | `/api/v1/assets/enroll` | `X-KPII-Bootstrap` |
| POST | `/api/v1/scans` | 등록키 HMAC 서명 |
| GET | `/api/v1/assets/pending` | 역할 토큰 / 세션 |
| GET | `/api/v1/findings` | 역할 토큰 / 세션 |
| GET | `/api/v1/stats/summary` | 역할 토큰 / 세션 |
| GET | `/api/v1/exports/report.xlsx` | 담당자·부서장 |
| GET | `/api/v1/exports/actions.xlsx` | 담당자·부서장 |
| GET | `/api/v1/exports/pending.xlsx` | 담당자·부서장 |
| GET | `/api/v1/exports/summary.pdf` | owner 외 전 역할 |

## 2-1. 대시보드

`http://<서버>/login` 으로 접속한다. 계정·역할·운영 비밀번호를 넣으면 서명된
세션 쿠키가 발급된다(HttpOnly · SameSite=Lax · 8시간). 쿠키 값을 손으로 고쳐
역할을 올릴 수 없도록 마스터 키로 HMAC 서명한다.

| 화면 | 경로 | 쓰임 |
|---|---|---|
| 전사 현황 | `/dashboard` | 실행률·등급 분포·조치 대상 상위 자산 |
| 부서별 | `/dashboard/departments` | 부서 단위 실행률과 위험 |
| 자산 | `/dashboard/assets` | 자산별 결과, 상세로 이동 |
| 자산 상세 | `/dashboard/assets/{id}` | 검출 파일·마스킹 예시·조치 기록 |
| 미실행 자산 | `/dashboard/pending` | 심사에서 가장 먼저 묻는 화면 |
| 조치 이행 | `/dashboard/actions` | 이행대장과 확인 여부 |
| 회차 비교 | `/dashboard/trend` | 전기 대비 증감 |

## 2-2. 증적 문서

| 문서 | 내용 |
|---|---|
| 결과보고서 XLSX | 전사 요약 / 부서별 / 자산별 / **열람 실패 목록** 4개 시트 |
| 조치 이행대장 XLSX | 파일별 조치와 **이행 확인 여부** (재점검으로 확인된 것만 '확인됨') |
| 미실행 자산 XLSX | 미실행 목록 + 사유·조치계획 기입란 |
| 요약 PDF | 결재·제출용 1장. 점검 개요·등급별 결과·부서별·전기 대비·**범위와 한계** |

한글 PDF 는 reportlab 내장 CID 폰트를 쓴다 — 외부 폰트 파일을 배포에 끼워
넣지 않아도 되고 라이선스 문제도 없다.

> 증적 문서에는 파일 경로가 들어가므로 `auditor` 역할은 XLSX 를 받지 못한다.
> 경로가 없는 요약 PDF 만 허용된다. 모든 다운로드는 감사로그에 남는다.

### 역할별 열람 범위

| 역할 | 자산 범위 | 경로 노출 |
|---|---|---|
| `owner` | 본인 자산 | 전체 경로 |
| `manager` | 소속 부서 | 파일명 + 정규화 경로 |
| `privacy_officer` | 전사 | 전체 경로 (조회가 감사로그에 남음) |
| `auditor` | 전사 | 경로·샘플 비노출 |

### 사내 디렉터리(LDAP) 인증

`KPII_LDAP_URL` 을 설정하면 대시보드 로그인이 사내 디렉터리 인증으로 바뀐다.
**파일럿 공유 비밀번호는 그 즉시 통하지 않는다** — 두 방식이 함께 살아 있으면
공유 비밀번호 하나로 전사 열람이 다시 열리기 때문이다.

바뀌는 것은 두 가지다.

1. **비밀번호를 사용자 본인 DN 으로 재바인드해서 검증한다.** 서비스 계정은
   사용자 DN 을 *찾는* 데만 쓰고 인증에는 쓰지 않는다.
2. **역할이 그룹 소속에서만 정해진다.** 로그인 화면의 역할 선택 칸이 사라지고,
   폼에 `role` 을 실어 보내도 무시된다. 매핑되는 그룹이 없는 계정은 **로그인이
   거부**된다 — 기본 역할을 주지 않는다.

설정은 전부 환경변수다. 예시와 설명은 `server/.env.example` 에 있다
(`.env` 는 `.gitignore` 에 걸려 있다 — 자격증명이 저장소에 들어가면 안 된다).

```bash
cp server/.env.example server/.env    # 채운 뒤
set -a && . server/.env && set +a
```

**트리 구조는 회사마다 다르다.** 사용자 필터와 그룹 조회 방식을 맞추기 전에
실제 서버를 한 번 들여다본다. 조회만 하고 아무것도 바꾸지 않는다.

```bash
cd server
python -m app.ldap_probe                 # ou · 그룹 · 사용자 샘플
python -m app.ldap_probe --account hong  # 이 계정이 어떤 역할을 받는지
```

`--account` 는 비밀번호 없이 **검색 결과와 역할 판정만** 보여주므로, 그룹
매핑이 맞는지 로그인 전에 확인할 수 있다.

몇 가지 주의점:

- 그룹을 여러 개 적을 때는 `|` 또는 줄바꿈으로 구분한다. **콤마는 쓰지 않는다**
  — DN 안에 콤마가 들어 있어 조각나거나 한 덩어리로 붙는다. 잘못 적으면 서버가
  기동 때 거절한다.
- OpenLDAP 은 `memberOf` 오버레이가 꺼져 있는 경우가 많다. 그때는 그룹을
  역방향으로 검색한다(`KPII_LDAP_GROUP_FILTER`). 자동으로 넘어간다.
- 사설 CA 로 발급한 LDAPS 인증서라면 `KPII_LDAP_CA_CERT` 로 CA 를 지정한다.
  검증을 끄려면(`KPII_LDAP_TLS_VERIFY=0`) `KPII_LDAP_TLS_INSECURE_ACK=yes` 를
  함께 설정해야 한다 — 조용히 중간자 공격에 노출되지 않도록 한 번 더 묻는다.
- 한 사람이 여러 그룹에 속하면 **폭이 넓은 역할**이 이긴다
  (`privacy_officer` > `auditor` > `manager` > `owner`). 어느 그룹이 역할을
  정했는지 감사로그에 남는다.

LDAP 을 아직 켜지 않았더라도, 운영 서버라면 `KPII_DEV_AUTH=0` 으로 파일럿
로그인을 꺼 둔다. 파일럿 토큰(`X-KPII-Token: role:account`)도 같은 스위치로
막힌다.

## 3. 원문이 전송되지 않는다는 보증

세 겹으로 막는다.

1. **타입** — `Sample.from_detection()` 이 `mask_value()` 를 강제로 통과시킨다.
2. **테스트** — `tests/unit/scanner/test_payload_no_leak.py` 가 페이로드 전체를
   원본 문자열과 그 변형(하이픈 제거·공백 삽입)으로 전수 검색해 0건을 보증한다.
   마스킹을 무력화하면 이 테스트가 실패하는 것도 확인했다.
3. **서버** — 모든 수집 스키마가 `extra="forbid"` 라서 스키마에 없는 필드가
   하나라도 오면 요청 전체를 거절한다. 마스킹 흔적이 없는 샘플도 거절한다.

## 3-1. 검사하는 파일 포맷

| 분류 | 확장자 |
|---|---|
| 텍스트·표 | `.txt .md .log .csv .tsv` |
| 한컴 | `.hwp .hwpx` |
| MS 오피스 (신) | `.docx .docm .dotx .xlsx .xlsm .xltx .pptx .pptm .potx` |
| MS 오피스 (97-2003) | `.doc .xls .ppt` |
| PDF | `.pdf` (텍스트 레이어) |
| 압축 | `.zip .egg .jar .alz` — 한 단계 재귀 |
| 메일 | `.eml .msg` — 헤더·본문·첨부 |
| 구조화·덤프 | `.json .xml .sql .dump .bak` |

**열람불가로 집계되는 것** — 암호·DRM 문서, 텍스트 레이어 없는 스캔 PDF,
`.7z`/`.rar` 압축, 바이너리 `.bak`(SQL Server 백업 등), 크기·시간 상한 초과.
개인정보가 없다는 뜻이 아니라 **확인하지 못했다**는 뜻이며, 결과보고서의
'열람 실패 목록' 시트에 그대로 나옵니다.

> 압축 파일은 멤버 수 256개, 멤버당 32MB, 전체 128MB, 압축률 200배 상한을
> 둡니다. 초과하면 조용히 넘어가지 않고 열람불가로 기록합니다 — 압축 폭탄
> 하나가 점검 전체를 멈춰 세우지 않게 하면서, 못 본 파일을 숨기지도 않습니다.

### 형태에 대한 내성

"어떤 값을 찾는가" 만큼 "**어떤 형태로 담겨 있어도** 찾는가" 가 중요합니다.
같은 사람 5명의 12개 항목을 **294가지 (포맷 × 레이아웃) 조합**으로 심어
17,614건의 값이 추출·검출을 거쳐 몇 건이나 살아남는지 회귀 테스트로
측정합니다 (`tests/unit/io_/test_format_layout_corpus.py`, 현재 **99.88%**).

레이아웃 축은 다음을 포함합니다.

- 텍스트 — `라벨: 값` / 콜론 없음 / 전각 콜론 / 자유 서술 / 양식 칸(글자
  사이 공백) / 줄바꿈으로 쪼개진 값 / 라벨과 값이 다른 줄(세로 배치) /
  글머리표 / 점선 채움 / 괄호 / `키=값` / 세미콜론 한 줄 / 따옴표 / 탭
  들여쓰기 / 슬래시 구분
- 표 — 사람이 행 / 항목이 행(전치) / 제목 행이 위에 붙은 표 / 빈 행으로
  나뉜 표 / 한 파일에 표 두 개 / 알아볼 수 없는 열(연번·구분·비고)이 섞인
  표 / 머리글이 반복되는 인쇄용 표 / 미기재 항목이 있는 표

셀 하나가 통째로 죽는 원인은 대개 패턴이 아니라 **추출·정규화** 입니다.
실제로 이 코퍼스가 `.ppt`·`.doc` 의 제어문자 삭제, PDF 줄바꿈 이어붙이기,
CRLF CSV 의 마지막 열, 주소 괄호의 항목 삼킴을 찾아냈습니다.

## 4. 라이브러리로 쓰기

```python
from ko_pii.scanner import ScanConfig, scan, build_payload

config = ScanConfig(policy_version="2026H2", roots=("/home/user/docs",))
report = scan(config, state_path="state.sqlite", lower_priority=False)

for finding in report.findings:
    print(finding.verdict.value, finding.path, finding.label_counts)

payload = build_payload(report, asset={"hostname": "PC-01"})   # 마스킹된 것만
```

## 5. 임계값 조정 (Phase 0)

기본 임계값은 **확정치가 아니다.** 실제 업무문서로 재고 나서 정한다.

```python
from ko_pii.scanner import ScanConfig, VerdictThresholds

config = ScanConfig(
    policy_version="2026H2-tuned",
    thresholds=VerdictThresholds(
        critical_identifier_count=5,   # 고유식별정보 몇 건부터 CRITICAL
        critical_rows=50,              # 결합 행 몇 줄부터 CRITICAL
        high_rows=10,
        medium_contact_count=20,
    ),
)
```

임계값을 바꾸면 정책 지문이 달라져 **증분 캐시가 자동으로 무효화**된다.
정책만 고치고 옛 등급이 남아 있는 사고를 막기 위한 것이다.
