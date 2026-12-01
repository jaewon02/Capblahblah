# 경보기 SIEM 관리자

기능정의서 2차 **No 1–238 전체**(8개 영역)를 구현한 SIEM 관리자 웹입니다. 기준 문서는 다음과 같습니다.
- `경보기_테이블명세서.xlsx` v0.1: DB 구조는 이 문서에서 벗어나지 않습니다 (테이블 26개, `db/schema.sql`).
- 기능정의서 2차 (`SIEM 관리자페이지 기능정의서` 시트 No 1–238, 시트1 LG_01_01–06 · LO_02_01)
- WBS (`경보기_SIEM_WBS_인증테이블_연계_전제원.xlsx`) · 목업 `Rules.html` · `Alerts.html`

기준 문서(엑셀 3개)와 팀 DB 덤프(`db_dump/`)는 팀 내부 자료라 저장소에 올리지 않습니다. 팀원에게 **`경보기_SIEM_팀문서_*.zip`** · **`경보기_SIEM_더미데이터_*.zip`** 을 따로 받으십시오. 기능 테스트용 더미 덤프(`db/dummy/`)만 저장소에 포함되어 있습니다.
업로드 로그 파일과 생성한 보고서는 `STORAGE_DIR`(기본 `./storage`)에 쌓이며 저장소에서 제외됩니다(`.gitignore`).

```
run.py              실행 진입점 (python run.py)
frontend/           React 18 · Vite 화면 (메뉴 8개 + 로그인 · 비밀번호 변경)
alarm/              Flask API · Python 3.12 · psycopg 3 · PostgreSQL 16
  auth.py           1. 로그인 · 세션 · 비밀번호 (No 1–24)
  collect.py        2. 수집 대상 · 파일 업로드 · REST API 수집 · 수집 상태 · 이력 (No 25–54)
  syslog.py         2. Syslog 수신기 (UDP · TCP, 백그라운드 스레드)
  logs.py           3. 원본 로그 · 정규화 이벤트 · 파싱 결과 조회 (No 55–85)
  parser.py         3. 파싱 · 정규화 엔진 (수집 직후 자동 파싱, 5초 주기)
  analysis.py       4. 이벤트 분석 · 연관 · 3줄 요약 · 위험 등급 재정의 (No 86–116)
  rules.py          5.1 탐지 규칙 관리
  detect.py         5.2 탐지 엔진 (백그라운드 스레드, 10초 주기)
  threats.py        5.3 탐지 결과
  alerts.py         5.4 경보 관리
  events.py         normalized_event · raw_log 조회 (탐지 엔진용)
  dashboard.py      6. 대시보드 · 사용자 화면 설정 (No 153–186, 214–218)
  stats.py          6 · 7. 시간별 이벤트 집계 (stat_event_hourly)
  reports.py        7. 보고서 생성(PDF · CSV) · 이력 · 다운로드 (No 187–212)
  settings.py       8. 시스템 설정 · 시스템 정보 · 관리자 이력 (No 213–238)
  maintenance.py    월 파티션 생성 · 보관 기간 경과 파티션 삭제 (WBS 2.6)
  jobs.py           1분 주기 작업 (집계 · REST 배치 · 보관 정책 · 상태 갱신)
  cli.py            관리 명령 (계정 생성 · 비밀번호 재설정)
  api.py            JSON API (/api/**) · 로그인 · 역할 권한 검사
  dev.py            개발용 테스트 API (/api/dev/**)
db/                 DDL · 초기 데이터
  dummy/            기능 테스트용 더미 데이터 덤프 · 생성 스크립트 (db/dummy/README.md)
```

## 실행 방법

### 준비물
| 도구 | 버전 | 용도 |
|---|---|---|
| PostgreSQL | 16 | DB |
| Python | 3.12 (3.10 이상) | 백엔드 (Flask API · 수집 · 파싱 · 탐지 엔진) |
| Node.js | 18 이상 | 프론트엔드 (React 빌드 · 개발 서버) |

아래 명령은 모두 **PowerShell**에서 저장소 최상위 폴더 기준입니다.

### 1. DB 생성 (최초 1회)
1. `db\create-database.sql` 의 `'change-me'` 를 원하는 비밀번호로 바꿉니다.
2. 아래 세 명령을 순서대로 실행합니다. 첫 번째는 `postgres` 비밀번호, 나머지는 1번에서 정한 `siem` 비밀번호를 입력합니다.

```powershell
$env:PGCLIENTENCODING = 'UTF8'; & 'C:\Program Files\PostgreSQL\16\bin\psql.exe' -U postgres -h localhost -f 'db\create-database.sql'
```
```powershell
& 'C:\Program Files\PostgreSQL\16\bin\psql.exe' -U siem -h localhost -d siem -v ON_ERROR_STOP=1 -f 'db\schema.sql'
```
```powershell
& 'C:\Program Files\PostgreSQL\16\bin\psql.exe' -U siem -h localhost -d siem -v ON_ERROR_STOP=1 -f 'db\data.sql'
```
테이블 26개(`\dt`)가 보이면 정상입니다. 더미 데이터를 쓸 때는 이 단계 대신 [db/dummy/README.md](db/dummy/README.md) 를 따릅니다.

### 2. 백엔드 (Flask API · 포트 8080)

**설치 (최초 1회)**
```powershell
python -m venv .venv; .venv\Scripts\pip install -r requirements.txt
```

**관리자 계정 만들기 (빈 DB 에서 최초 1회)** — `data.sql` 에는 계정이 없어 로그인할 수 없습니다. 비밀번호는 입력 창에서 받습니다(10자 이상 · 영문 · 숫자 · 특수문자). 더미 데이터를 넣었다면 건너뜁니다.
```powershell
$env:DB_PASSWORD = '비밀번호'; .venv\Scripts\python -m alarm.cli create-user admin --name 관리자
```
분석가 · 조회 전용 계정은 `--role ANALYST` · `--role VIEWER`, 비밀번호 분실 · 잠금 해제는 `reset-password <ID>` 입니다.

**실행** — `DB_PASSWORD` 에 `siem` 비밀번호를 넣습니다. 종료는 `Ctrl+C`.
```powershell
$env:DB_PASSWORD = '비밀번호'; .venv\Scripts\python run.py
```
`경보기 SIEM 실행 중: http://localhost:8080` 이 나오면 정상입니다. 함께 시작되는 백그라운드 작업은 다음과 같습니다.

| 작업 | 주기 | 설명 |
|---|---|---|
| Syslog 수신기 | 상시 | UDP · TCP `5514` 수신 → 송신 IP 로 수집 대상을 찾아 원문 저장 |
| 파싱 엔진 | 5초 | 파싱 대기(PENDING) 원본 로그를 파싱 · 정규화 |
| 탐지 엔진 | 10초 | 새 정규화 이벤트를 활성 탐지 규칙과 비교 → 위협 이벤트 · 경보 |
| 1분 작업 | 1분 | 시간별 이벤트 집계, REST API 배치 수집(cron), 보관 기간 경과 파티션 삭제(`log.purge_time`), 상태 갱신 |

| 환경변수 | 기본값 | 설명 |
|---|---|---|
| `DB_PASSWORD` | (없음) | `siem` 계정 비밀번호 |
| `DB_HOST` · `DB_PORT` · `DB_NAME` · `DB_USERNAME` | `localhost` · `5432` · `siem` · `siem` | DB 접속 정보 |
| `APP_PROFILE` | `dev` | `dev`면 테스트용 API `/api/dev/**`가 켜집니다(로그인 없이 동작). 운영은 `prod` |
| `PORT` · `HOST` | `8080` · (없음) | 서버 포트 · 주소. `HOST`가 없으면 `localhost`(IPv4 · IPv6 둘 다)에서 받습니다 |
| `DETECTION_INTERVAL_SEC` · `DETECTION_ENABLED` | `10` · `true` | 탐지 엔진 주기(초) · 사용 여부 |
| `PARSE_INTERVAL_SEC` · `JOBS_ENABLED` | `5` · `true` | 파싱 엔진 주기(초) · 파싱 엔진과 1분 작업 사용 여부 |
| `SYSLOG_ENABLED` · `SYSLOG_UDP_PORT` · `SYSLOG_TCP_PORT` | `true` · `5514` · `5514` | Syslog 수신기. 514 는 관리자 권한이 필요해 기본 5514 |
| `STORAGE_DIR` | `./storage` | 업로드 로그 파일 · 생성한 보고서를 두는 폴더 |
| `UPLOAD_MAX_MB` · `STORAGE_QUOTA_GB` | `50` · `100` | 업로드 최대 크기 · 저장 현황 화면의 전체 용량 |
| `SESSION_COOKIE_SECURE` | `false` | HTTPS 로 운영하면 `true` |
| `REFERENCE_TIME` | (없음) | 대시보드의 '현재' 기준 시각. 더미 데이터는 `2026-11-16T16:00:00+09:00` 으로 두면 1H · 24H · 7D 가 채워집니다 |
| `SIEM_SECRET_<참조이름>` | (없음) | REST API 수집 토큰. 예: `vault:siem/api-gw-token` → `SIEM_SECRET_VAULT_SIEM_API_GW_TOKEN` |
| `FLASK_DEBUG` | (없음) | `1`이면 Flask 개발 서버로 실행해 코드 수정 시 자동 재시작. 이때는 http://127.0.0.1:8080 으로 접속 |

- `run.py`는 WSGI 서버 waitress로 실행합니다. Flask 개발 서버는 IPv4만 받아서, Windows 브라우저로 `localhost`에 접속하면 요청마다 약 0.3초씩 늦어집니다.
- 서버는 **프로세스 1개**로만 띄웁니다(탐지 엔진의 처리 위치 · Syslog 버퍼가 메모리에 있기 때문).

### 3. 프론트엔드 (React · Vite)

**설치 (최초 1회)**
```powershell
cd frontend; npm install; cd ..
```

화면은 두 가지 방법 중 하나로 엽니다. 어느 쪽이든 **백엔드(8080)가 실행 중**이어야 합니다.

| 방법 | 명령 | 주소 | 언제 |
|---|---|---|---|
| **A. 빌드해서 8080으로** | `cd frontend; npm run build; cd ..` | http://localhost:8080 | 화면만 볼 때 · 배포. Flask가 `frontend/dist` 를 함께 내보냄 |
| **B. 개발 서버** | `cd frontend; npm run dev` | http://localhost:5173 | 화면 코드를 고칠 때. 저장하면 바로 반영, `/api` 는 8080으로 전달 |

- A 방식은 화면 코드를 고친 뒤 **`npm run build` 를 다시** 해야 8080에 반영됩니다.
- 빌드 없이 8080에 접속하면 "화면 빌드가 없습니다" 안내가 나옵니다.

### 더미 데이터로 시험하기 (선택)
기능정의서 238개 기능을 시험할 수 있는 14일치 데이터(로그 3,311건 · 위협 19건 · 경보 19건 · 테스트 계정 6개, 비밀번호 `Siem!Test2026`)를 `db/dummy/siem_dummy_20261116.sql` 로 제공합니다.
빈 `siem` DB에 넣는 방법과 기능별 데이터 · 테스트 계정은 [db/dummy/README.md](db/dummy/README.md) 를 보십시오. 대시보드를 시험할 때는 `REFERENCE_TIME` 을 위 표대로 설정합니다.

### 4. 동작 확인
`requests.http` 의 요청을 실행합니다 (VS Code REST Client 또는 IntelliJ HTTP Client). 0) 로그인을 먼저 실행합니다.
1. `POST /api/dev/simulate/ssh-bruteforce` — 테스트 이벤트 생성
2. 10초 안에 **위협 탐지 규칙 › 탐지 결과 탭**과 **경보 관리**에 새 항목이 생기는지 확인

시나리오는 `ssh-bruteforce`, `sudo-root`, `offhours-login`, `user-created`, `web-admin-scan`이 있습니다. 같은 시나리오를 바로 다시 넣으면 규칙의 **중복 억제 시간**(예: SSH 10분) 안이라 새 경보가 생기지 않는 것이 정상입니다.

수집부터 확인하려면 수집 대상을 **IP `127.0.0.1`, 수집 방식 Syslog** 로 등록한 뒤 같은 PC에서 Syslog 를 보냅니다. 수신 → 자동 파싱 → 탐지 → 경보까지 이어집니다.
```powershell
$u = New-Object Net.Sockets.UdpClient; $t = (Get-Date).ToString('MMM dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture); 1..12 | % { $m = [Text.Encoding]::UTF8.GetBytes("$t test sshd[$_]: Failed password for root from 203.0.113.9 port $(40000 + $_) ssh2"); [void]$u.Send($m, $m.Length, '127.0.0.1', 5514) }
```
(같은 원문은 중복으로 제외됩니다. 위 예시는 메시지마다 포트를 바꿔 12건이 모두 저장되고, SSH 반복 인증 실패 규칙(5분 10회 초과)에 걸립니다.)

## 역할 권한 (코드 정의 시트 `admin_user.role`)
| 역할 | 할 수 있는 것 |
|---|---|
| ADMIN 관리자 | 전체. 수집 대상 · 탐지 규칙 등록 · 수정 · 삭제, 시스템 설정 · 경보 정책 변경, 위험 등급 재정의 **승인 · 반려** |
| ANALYST 분석가 | 조회 전체 + 경보 처리 · 오탐 지정, 재정의 **요청**, 파일 업로드 · 다시 파싱 · REST 즉시 수집, 3줄 요약 생성, 보고서 생성 |
| VIEWER 조회 전용 | 조회 · 보고서 내려받기, 본인 비밀번호 · 화면 설정만 변경 |

본인이 요청한 재정의는 본인이 승인할 수 없습니다(명세서 CHECK `processed_by <> requested_by`).

## 구조 (기능-테이블 매핑 시트 기준)

| 영역 (No) | 모듈 | 화면 | 쓰는 테이블 (C 생성 / R 조회 / U 수정 / D 삭제) |
|---|---|---|---|
| 1. 로그인 · 인증 (1–24) | `auth.py` | `/login` · `/account` | C login_history · admin_session · admin_audit_log / R admin_user · system_setting / U admin_user · admin_session |
| 2. 로그 수집 (25–54) | `collect.py` · `syslog.py` | `/collect` | C collect_target · upload_file · collect_job · raw_log · admin_audit_log / U collect_target · collect_job / D collect_target(논리) |
| 3. 조회 · 파싱 · 정규화 (55–85) | `logs.py` · `parser.py` | `/logs` | C parse_result · normalized_event / R raw_log · parse_rule · event_type / U raw_log(parse_status) |
| 4. 분석 · 위험 등급 (86–116) | `analysis.py` | `/analysis` | C severity_override · admin_audit_log / R threat_event · threat_event_link · normalized_event / U threat_event · alert · normalized_event(severity) · severity_override |
| 5. 탐지 · 경보 (117–152) | `rules.py` · `detect.py` · `threats.py` · `alerts.py` | `/rules` · `/alerts` | C detection_rule · threat_event · threat_event_link · alert · alert_history / U normalized_event(severity) · alert / D detection_rule(논리) |
| 6. 대시보드 (153–186) | `dashboard.py` · `stats.py` | `/dashboard` | C · U stat_event_hourly · user_preference / R alert · threat_event · raw_log |
| 7. 보고서 (187–212) | `reports.py` | `/reports` | C report / R stat_event_hourly · threat_event · normalized_event · raw_log |
| 8. 시스템 설정 (213–238) | `settings.py` · `maintenance.py` | `/settings` | R · U system_setting · alert_policy · user_preference / R service_status · admin_audit_log · login_history / D 파티션 DROP |

- ORM 없이 SQL로 직접 다룹니다. 파티션 테이블(`raw_log`, `parse_result`, `normalized_event`)이 복합 PK이기 때문입니다.
- `threat_no`와 `alert_no`는 시퀀스 기반입니다. 형식은 `EVT-yyyyMMdd(KST)-0001`, `ALT-0001`입니다.
- 화면은 React가 그리고 모든 데이터는 `/api/**`로 주고받습니다. React 라우터 경로(`/rules`, `/alerts` 등)는 Flask가 `index.html`로 응답합니다.
- 각 백그라운드 작업은 `service_status` 의 `SYSLOG_RECEIVER` · `PARSER` · `DETECTOR` · `API_COLLECTOR` · `DB` 를 갱신하고, 60초 넘게 갱신이 없으면 시스템 정보 화면에서 '중지'로 보입니다.

### 화면 · API 경로
| 화면 | API |
|---|---|
| `/login` · `/account` | `POST /api/auth/login` · `POST /api/auth/logout` · `GET /api/auth/me` · `PUT /api/auth/password` |
| `/dashboard` | `/api/dashboard?period=1H\|24H\|7D`, `/api/preferences` |
| `/collect` | `/api/collect/targets`, `/api/collect/targets/{id}/run`, `/api/collect/upload`, `/api/collect/stats`, `/api/collect/jobs` |
| `/logs` | `/api/logs/raw`, `/api/logs/events`, `/api/parse/summary`, `/api/parse/results`, `/api/parse/rules`, `/api/parse/run` |
| `/analysis` | `/api/analysis/classify`, `/api/analysis/severity`, `/api/analysis/results`, `/api/analysis/threats/{id}` (`/related`, `/summary`), `/api/overrides` (`/{id}/approve`, `/{id}/reject`) |
| `/rules` 규칙 관리 · 탐지 결과 탭 | `/api/rules`, `/api/threats`, `/api/codes/log-types`, `/api/codes/event-types` |
| `/alerts` 경보 관리 | `/api/alerts`, `/api/alerts/summary`, `/api/alerts/{id}/status`, `/api/alerts/{id}/false-positive` |
| `/reports` | `/api/reports`, `/api/reports/{id}/download` |
| `/settings` | `/api/settings`, `/api/settings/storage` (`/purge`, `DELETE /months/{YYYY_MM}`), `/api/settings/alert-policies/{등급}`, `/api/settings/system`, `/api/settings/audit-logs`, `/api/settings/login-history` |

### 탐지 조건 형식 (명세서 예시 형식)
```json
condition_expr: {"all":[{"field":"extra.USER","op":"eq","value":"root"}]}
exceptions:     {"source_ip":["192.0.2.0/28"],"user_account":["svc-scanner"]}
evidence:       {"cond":"≥10회/5분","observed":"318회/5분"}
```
- **field**: `normalized_event` 컬럼명(`event_type_code`, `source_ip`, `user_account`, `host_name`, `dest_port` 등) 또는 `extra.<키>`
- **op**: `eq`, `ne`, `contains`, `regex`, `in`(값은 배열), `between`·`not_between`(`"a-b"`), `hour_between`·`hour_not_between`
  - `hour_` 연산자는 `event_time` 전용입니다. KST 시각 기준이며, `"9-18"`은 09:00~17:59입니다.
  - `regex`는 Python 정규식 문법입니다.
- **group_by**: `SOURCE_IP`, `USER_ACCOUNT`(`계정@호스트`), `TARGET`

## 명세서에 없어서 정한 것 (확인 필요)
| 항목 | 내용 |
|---|---|
| `alert_policy` 초기값 | INFO는 `NONE`, 나머지 4개 등급은 `IMMEDIATE`입니다. 근거는 코드 정의 시트의 "INFO = 경보 대상 아님"입니다. |
| `event_type`, 기본 탐지 규칙 | 기능정의서 LO_02_01의 탐지 대상 5종을 기준으로 넣었습니다. WBS 2.7에서 확정되면 교체합니다. |
| 탐지 처리 위치 | 저장할 테이블이 명세서에 없어 서버 메모리에 둡니다. 재시작하면 최근 60분(`DETECTION_STARTUP_LOOKBACK_MIN`)을 다시 읽고, 이미 탐지된 이벤트는 건너뜁니다. |
| 임계값 기준 | 기능정의서 No 134와 WBS 5.2.2.1의 "초과"를 따라 **초과(>)** 로 구현했습니다. 목업은 "≥"입니다. |
| 수집 주기 · 파싱 시점 (가정 · 이슈 #1 · #2) | 제안대로 Syslog 는 상시 수신, REST API 만 cron 배치입니다. 수집한 로그는 5초 안에 자동 파싱되고, 실패분은 화면에서 다시 파싱합니다. |
| 로그인 실패 안내 | 없는 계정 · 비밀번호 오류 · 잠김 · 비활성 모두 같은 문구입니다(No 4). 실제 사유는 `login_history.fail_reason` 에만 남습니다. |
| 비밀번호 해시 | bcrypt(cost 12)만 씁니다. 더미 데이터 계정도 bcrypt 입니다. Argon2id 로 바꾸려면 `auth.py` 의 해시 함수만 교체합니다. |
| 세션 | 쿠키(`SIEM_SESSION`, HttpOnly · SameSite=Lax)에 토큰, DB 에는 SHA-256 만 저장합니다. 마지막 활동 후 `auth.session_idle_min`(30분)이 지나면 만료되며, 화면의 자동 새로 고침은 활동으로 세지 않습니다. |
| Syslog 포트 · TLS | 기본 5514(UDP · TCP). TLS(6514)는 인증서 설정이 필요해 수신기에서 받지 않습니다. 등록되지 않은 송신 IP 의 메시지는 버립니다. 하루 1건의 AUTO 수집 작업에 건수를 누적합니다. |
| REST API 응답 형식 | JSON 배열(문자열 또는 객체 → 한 줄 JSON) 또는 줄 단위 텍스트. 토큰은 `SIEM_SECRET_<참조이름>` 환경변수에서 읽습니다. |
| 파일 업로드 | UTF-8 → CP949 순서로 읽고, 둘 다 실패하면 수집 작업을 FAIL(인코딩 감지 실패)로 남깁니다. 같은 대상에 같은 파일(SHA-256)을 다시 올리면 거부합니다. |
| 파싱 이벤트 유형 판별 | 규칙에 이벤트 유형이 없으면 추출 값(useradd → user_created, ACCEPT/DROP → fw_allow/fw_deny), 웹 응답 코드(403 · 404 · 그 외), 원문 문구(auditd)로 정합니다. 판별 실패는 `UNKNOWN_EVENT_TYPE` 실패 사유입니다. |
| 관련 로그 원문 (No 91) | 분석 화면의 위협 상세에 근거 로그 원문 최근 5건과 전체 연결 건수를 보여 줍니다(전체 20건은 탐지 결과 탭). |
| 3줄 요약 | 외부 AI 없이 근거 이벤트 · 같은 IP/계정의 이전 기록 · 이후 결과로 규칙 기반 문장을 만듭니다(무엇이 · 이전 기록 · 결과와 권고). |
| 재정의 승인 | 위협 이벤트 · 경보 · 근거 정규화 이벤트의 등급을 요청 등급으로 바꾸고 해당 시간대 집계를 다시 계산합니다. |
| 대시보드 집계 | 완료된 시간대는 `stat_event_hourly`, 진행 중인 시간과 아직 집계 안 된 시간은 원본에서 직접 셉니다. 공격 유형 TOP 5 = `event_type.attack_type` 이 있는 이벤트, 공격 IP TOP 5 = 그 이벤트의 출발지 IP. |
| 대시보드 조회 기간 (No 184) | 현황 · 분포 · TOP 5 · 최근 탐지 · 최근 경보가 선택한 기간(1H · 24H · 7D)을 따릅니다. 시간대별 그래프는 1H · 24H 는 최근 24시간, 7D 는 최근 168시간이고, 일자별 그래프는 항상 최근 7일입니다(1시간 · 하루로는 막대가 1–2개뿐). 미확인 경보 건수는 기간과 무관한 현재 처리 대기 건수입니다. |
| 보고서 항목 | 보안 현황: 기간별 이벤트 통계 · 수집 대상별 로그 통계 / 위협 분석: 등급별 위협 · 공격 유형별 통계 · 상위 IP 10개. 주간 = 시작일부터 7일, 월간 = 시작일이 속한 달. |
| 보관 정책 · 파티션 | 매일 `log.purge_time`(KST)에 상한 경계가 보관 기간보다 오래된 월 파티션을 DROP 하고 관리자 이력에 남깁니다. 다음 3개월 파티션은 자동 생성합니다(경계는 UTC). |
| 수집 로그 수동 삭제 (시트1 LG_01_06) | 명세서 삭제 정책(파티션 단위 DROP)에 맞춰 관리자가 **지난 달**을 골라 `raw_log` · `parse_result` · `normalized_event` 의 그 달 파티션을 함께 삭제합니다. 이번 달과 앞으로 올 달은 적재 중이라 막습니다. 건수와 함께 관리자 이력에 남습니다. |
| 로그 저장 현황 | DB 서버 디스크를 직접 알 수 없어 `STORAGE_QUOTA_GB` 대비 DB 크기로 사용률을 보여 줍니다. |
| 설정 변경 범위 | 화면에서 바꿀 수 있는 `system_setting` 키는 코드 정의 시트의 8개이며 키마다 허용 범위가 있습니다. 탐지 임계값(`detect.default_window_sec` · `detect.default_threshold`, No 227–228)은 탐지 규칙 등록 화면의 시간 창 · 임계 횟수 기본값으로 쓰입니다. |

### 더미 데이터 관련 알려진 사항
- 더미 파싱 규칙 `auditd 상태 변경` 의 추출 패턴(`...Service|rule deleted.*)$`)은 원문 끝의 마침표(`Service.`) 때문에 실제로는 일치하지 않습니다. 더미의 `auditd_stopped` 이벤트는 생성 스크립트가 직접 넣은 것이라, 같은 원문을 다시 파싱하면 `MISSING_FIELD` 로 실패합니다. 규칙의 패턴을 `Service\.?` 로 고쳐야 합니다.
- `analyst03` 의 잠금은 2026-11-16 16:12 에 자동 해제되므로 지금은 정상 로그인됩니다. 잠금을 시험하려면 틀린 비밀번호로 5회 시도하십시오.
