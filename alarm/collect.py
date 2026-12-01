"""로그 수집 관리 (WBS 3.3 · LG_01_01–02 · No 25–54).

기능-테이블 매핑
  수집 대상 관리 (26–36)   C collect_target · admin_audit_log / R collect_target · log_type / U / D(논리)
  자동 · 수동 수집 (37–44)  C collect_job · raw_log · upload_file / R collect_target
                           U collect_target(last_collected_at) · collect_job
  수집 상태 · 이력 (45–54)  R collect_job · raw_log

수집한 로그는 원문 그대로 raw_log 에 parse_status='PENDING' 으로 저장하고, 파싱은 별도 단계(parser.py)가 한다.
(가정 · 이슈 #2 제안대로 수집 직후 자동 파싱 + 실패분 수동 재시도)
"""
import hashlib
import ipaddress
import json
import logging
import os
import re
import urllib.error
import urllib.request
import uuid
from datetime import timedelta
from pathlib import Path

from . import db
from .common import (
    AUDIT_CREATE, AUDIT_DELETE, AUDIT_UPDATE, KST, ApiError, audit, blank_to_none, current_user_id,
    date_clauses, get_setting, iso, now_utc, page_result, paging, truncate,
)

log = logging.getLogger(__name__)

MENU = "로그 수집 관리"
TABLE = "collect_target"
METHODS = ("SYSLOG", "REST_API", "FILE_UPLOAD")
METHOD_LABELS = {"SYSLOG": "Syslog 수신", "REST_API": "REST API 수집", "FILE_UPLOAD": "파일 업로드"}
PROTOCOLS = ("UDP", "TCP", "TLS")
JOB_STATUSES = ("RUNNING", "SUCCESS", "PARTIAL", "FAIL")


# ───────────── 수집 대상 (No 26–36) ─────────────

_TARGET_SELECT = """
    SELECT t.*, host(t.ip_address) AS ip, lt.name AS log_type_name
      FROM collect_target t
      LEFT JOIN log_type lt ON lt.log_type_code = t.log_type_code
"""


def target_response(r):
    return {
        "targetId": r["target_id"],
        "name": r["name"],
        "ipAddress": r["ip"],
        "description": r["description"],
        "logTypeCode": r["log_type_code"],
        "logTypeName": r["log_type_name"],
        "collectMethod": r["collect_method"],
        "collectMethodLabel": METHOD_LABELS.get(r["collect_method"], r["collect_method"]),
        "syslogProtocol": r["syslog_protocol"],
        "syslogPort": r["syslog_port"],
        "apiUrl": r["api_url"],
        "apiCredentialRef": r["api_credential_ref"],
        "collectCron": r["collect_cron"],
        "active": r["is_active"],
        "lastCollectedAt": iso(r["last_collected_at"]),
        "createdBy": r["created_by"],
        "createdAt": iso(r["created_at"]),
        "updatedAt": iso(r["updated_at"]),
    }


def list_targets(conn):
    """등록된 수집 대상 목록 (No 34). 논리 삭제된 대상은 제외."""
    rows = conn.execute(f"{_TARGET_SELECT} WHERE t.deleted_at IS NULL ORDER BY t.target_id").fetchall()
    return [target_response(r) for r in rows]


def get_target(conn, target_id):
    return target_response(_find_target(conn, target_id))


def _find_target(conn, target_id, lock=False):
    row = conn.execute(f"{_TARGET_SELECT} WHERE t.target_id = %s AND t.deleted_at IS NULL"
                       + (" FOR UPDATE OF t" if lock else ""), (target_id,)).fetchone()
    if row is None:
        raise ApiError.not_found("수집 대상")
    return row


def create_target(conn, req):
    """서버/장비 정보 · 로그 유형 · 수집 방식 등록 (No 27–30)."""
    v = _validate_target(conn, req, None)
    row = conn.execute(
        """
        INSERT INTO collect_target (name, ip_address, description, log_type_code, collect_method, syslog_protocol,
                                    syslog_port, api_url, api_credential_ref, collect_cron, is_active, created_by)
        VALUES (%(name)s, %(ip)s::inet, %(description)s, %(log_type_code)s, %(collect_method)s, %(syslog_protocol)s,
                %(syslog_port)s, %(api_url)s, %(api_credential_ref)s, %(collect_cron)s, %(active)s, %(user)s)
        RETURNING target_id
        """, {**v, "user": current_user_id()}).fetchone()
    after = get_target(conn, row["target_id"])
    audit(conn, MENU, AUDIT_CREATE, TABLE, row["target_id"], None, after, f"수집 대상 등록: {v['name']}")
    return after


def update_target(conn, target_id, req):
    """대상 정보 · 로그 유형 · 수집 방식 변경, 변경 내역을 관리자 이력에 기록 (No 36)."""
    before = target_response(_find_target(conn, target_id, lock=True))
    v = _validate_target(conn, req, target_id)
    conn.execute(
        """
        UPDATE collect_target
           SET name = %(name)s, ip_address = %(ip)s::inet, description = %(description)s,
               log_type_code = %(log_type_code)s, collect_method = %(collect_method)s,
               syslog_protocol = %(syslog_protocol)s, syslog_port = %(syslog_port)s, api_url = %(api_url)s,
               api_credential_ref = %(api_credential_ref)s, collect_cron = %(collect_cron)s,
               is_active = %(active)s, updated_at = now()
         WHERE target_id = %(target_id)s
        """, {**v, "target_id": target_id})
    after = get_target(conn, target_id)
    audit(conn, MENU, AUDIT_UPDATE, TABLE, target_id, before, after, f"수집 대상 수정: {v['name']}")
    return after


def delete_target(conn, target_id):
    """논리 삭제 (No 32). 과거 로그와의 연결을 유지하기 위해 행은 남긴다."""
    before = target_response(_find_target(conn, target_id, lock=True))
    conn.execute("UPDATE collect_target SET deleted_at = now(), is_active = FALSE, updated_at = now() "
                 "WHERE target_id = %s", (target_id,))
    audit(conn, MENU, AUDIT_DELETE, TABLE, target_id, before, None, f"수집 대상 삭제: {before['name']}")


def _validate_target(conn, req, target_id):
    if not isinstance(req, dict):
        raise ApiError.bad_request("입력값을 확인하세요.")
    name = blank_to_none(req.get("name"))
    if name is None:
        raise ApiError.bad_request("대상 이름은 필수입니다.")
    if len(name) > 100:
        raise ApiError.bad_request("대상 이름은 100자 이하로 입력하세요.")
    dup = conn.execute("SELECT 1 FROM collect_target WHERE name = %s AND deleted_at IS NULL AND target_id <> %s",
                       (name, target_id or 0)).fetchone()
    if dup:
        raise ApiError(409, f"같은 이름의 수집 대상이 이미 있습니다: {name}")
    ip = blank_to_none(req.get("ipAddress"))
    try:
        ip = str(ipaddress.ip_address(ip or ""))
    except ValueError:
        raise ApiError.bad_request("IP 주소 형식을 확인하세요.") from None
    description = blank_to_none(req.get("description"))
    if description and len(description) > 500:
        raise ApiError.bad_request("설명은 500자 이하로 입력하세요.")
    log_type = blank_to_none(req.get("logTypeCode"))
    if not log_type or not conn.execute("SELECT 1 FROM log_type WHERE log_type_code = %s", (log_type,)).fetchone():
        raise ApiError.bad_request("로그 유형을 선택하세요.")
    method = req.get("collectMethod")
    if method not in METHODS:
        raise ApiError.bad_request("수집 방식을 선택하세요.")

    v = {"name": name, "ip": ip, "description": description, "log_type_code": log_type, "collect_method": method,
         "syslog_protocol": None, "syslog_port": None, "api_url": None, "api_credential_ref": None,
         "collect_cron": None, "active": req.get("active", True) is not False}
    if method == "SYSLOG":
        protocol = req.get("syslogProtocol") or "UDP"
        if protocol not in PROTOCOLS:
            raise ApiError.bad_request("Syslog 프로토콜은 UDP, TCP, TLS 중 하나입니다.")
        port = req.get("syslogPort") or 514
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise ApiError.bad_request("Syslog 포트는 1–65535 사이의 정수입니다.")
        v.update(syslog_protocol=protocol, syslog_port=port)
    elif method == "REST_API":
        url = blank_to_none(req.get("apiUrl"))
        if not url or not re.match(r"^https?://", url, re.I):
            raise ApiError.bad_request("API URL 은 http:// 또는 https:// 로 시작해야 합니다.")
        if len(url) > 500:
            raise ApiError.bad_request("API URL 은 500자 이하로 입력하세요.")
        ref = blank_to_none(req.get("apiCredentialRef"))
        if ref and len(ref) > 200:
            raise ApiError.bad_request("API 인증정보 참조는 200자 이하로 입력하세요.")
        cron = blank_to_none(req.get("collectCron")) or "0 2 * * *"
        try:
            Cron(cron)
        except ValueError as e:
            raise ApiError.bad_request(f"수집 주기(cron) 형식 오류: {e}") from None
        v.update(api_url=url, api_credential_ref=ref, collect_cron=cron)
    return v


# ───────────── 적재 공통: 중복 검사 후 raw_log 저장 (No 39, 42–44) ─────────────

def ingest(conn, target, job_id, lines, received_at, sender_ip=None, log_type_code=None):
    """원문 그대로 raw_log 에 저장. (저장 건수, 중복 제외 건수)

    중복 판별: SHA-256(원문). 원문에 발생 시각이 들어 있으므로 '원문 · 시각 기준'(No 44)을 만족한다.
    같은 대상 · 같은 해시가 보관 기간 안에 이미 있으면 제외 (명세서 TB_09 dedup_hash 설명).
    """
    lines = [ln for ln in (s.rstrip("\r\n") for s in lines) if ln.strip()]
    if not lines:
        return 0, 0
    hashes = [hashlib.sha256(ln.encode("utf-8")).hexdigest() for ln in lines]
    retention = int(get_setting(conn, "log.retention_days", 90))
    existing = {r["dedup_hash"] for r in conn.execute(
        """
        SELECT dedup_hash FROM raw_log
         WHERE target_id = %s AND dedup_hash = ANY(%s) AND received_at >= %s
        """, (target["target_id"], list(set(hashes)), received_at - timedelta(days=retention))).fetchall()}

    rows, seen, duplicates = [], set(), 0
    for ln, h in zip(lines, hashes):
        if h in existing or h in seen:
            duplicates += 1
            continue
        seen.add(h)
        rows.append((received_at, target["target_id"], job_id, log_type_code or target["log_type_code"],
                     sender_ip, ln, h))
    if rows:
        with conn.cursor() as cur:
            cur.executemany(
                """
                INSERT INTO raw_log (received_at, target_id, job_id, log_type_code, sender_ip, raw_message, dedup_hash)
                VALUES (%s, %s, %s, %s, %s::inet, %s, %s)
                """, rows)
        conn.execute("UPDATE collect_target SET last_collected_at = %s WHERE target_id = %s",
                     (received_at, target["target_id"]))
    return len(rows), duplicates


def _start_job(conn, target, trigger, file_id=None, status="RUNNING"):
    return conn.execute(
        """
        INSERT INTO collect_job (target_id, collect_method, trigger_type, file_id, started_at, status)
        VALUES (%s, %s, %s, %s, now(), %s) RETURNING job_id
        """, (target["target_id"], target["collect_method"], trigger, file_id, status)).fetchone()["job_id"]


def _finish_job(conn, job_id, status, collected, duplicates, cause=None, message=None):
    conn.execute(
        """
        UPDATE collect_job SET finished_at = now(), status = %s, collected_count = collected_count + %s,
               duplicate_count = duplicate_count + %s, error_cause = %s, error_message = %s
         WHERE job_id = %s
        """, (status, collected, duplicates, truncate(cause, 200), message, job_id))


# ───────────── Syslog 일별 작업 (syslog.py 가 호출) ─────────────

def syslog_job(conn, target):
    """Syslog 는 상시 수신이라 대상별로 하루(KST) 1건의 AUTO 작업에 건수를 누적한다.

    지난 날짜의 RUNNING 작업은 SUCCESS 로 마감한다.
    """
    today = now_utc().astimezone(KST).replace(hour=0, minute=0, second=0, microsecond=0)
    conn.execute(
        """
        UPDATE collect_job SET status = 'SUCCESS', finished_at = %s
         WHERE target_id = %s AND trigger_type = 'AUTO' AND collect_method = 'SYSLOG'
           AND status = 'RUNNING' AND started_at < %s
        """, (today, target["target_id"], today))
    row = conn.execute(
        """
        SELECT job_id FROM collect_job
         WHERE target_id = %s AND trigger_type = 'AUTO' AND collect_method = 'SYSLOG' AND started_at >= %s
         ORDER BY job_id DESC LIMIT 1
        """, (target["target_id"], today)).fetchone()
    return row["job_id"] if row else _start_job(conn, target, "AUTO")


def add_to_job(conn, job_id, collected, duplicates):
    conn.execute("UPDATE collect_job SET collected_count = collected_count + %s, "
                 "duplicate_count = duplicate_count + %s WHERE job_id = %s", (collected, duplicates, job_id))


def syslog_targets(conn):
    """송신 IP → 수집 대상 (SYSLOG 방식 · 사용 중 · 삭제 안 됨)."""
    rows = conn.execute(
        """
        SELECT target_id, name, host(ip_address) AS ip, log_type_code, collect_method
          FROM collect_target
         WHERE collect_method = 'SYSLOG' AND is_active AND deleted_at IS NULL
        """).fetchall()
    return {r["ip"]: r for r in rows}


# ───────────── 파일 업로드 (No 41–42) ─────────────

ENCODINGS = ("utf-8-sig", "cp949")


def upload(conn, storage_dir, target_id, log_type_code, filename, data):
    """업로드 파일을 저장소에 두고 메타데이터(upload_file) · 수집 작업(MANUAL) · 원본 로그를 저장."""
    target = _find_target(conn, target_id)
    log_type_code = blank_to_none(log_type_code) or target["log_type_code"]
    if not conn.execute("SELECT 1 FROM log_type WHERE log_type_code = %s", (log_type_code,)).fetchone():
        raise ApiError.bad_request(f"알 수 없는 로그 유형입니다: {log_type_code}")
    if not data:
        raise ApiError.bad_request("빈 파일입니다.")
    original = truncate(os.path.basename(filename or "upload.log"), 255)
    sha = hashlib.sha256(data).hexdigest()
    same = conn.execute("SELECT uploaded_at FROM upload_file WHERE target_id = %s AND sha256 = %s "
                        "ORDER BY file_id DESC LIMIT 1", (target_id, sha)).fetchone()
    if same:
        raise ApiError(409, f"같은 파일이 이미 업로드되어 있습니다 ({same['uploaded_at'].astimezone(KST):%Y-%m-%d %H:%M}).")

    now = now_utc()
    rel = Path("uploads") / f"{now.astimezone(KST):%Y/%m}" / f"{uuid.uuid4().hex}_{_safe_name(original)}"
    dest = Path(storage_dir) / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)

    text, encoding = _decode(data)
    file_id = conn.execute(
        """
        INSERT INTO upload_file (target_id, log_type_code, original_name, stored_path, file_size, sha256, encoding,
                                 uploaded_by)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING file_id
        """, (target_id, log_type_code, original, rel.as_posix(), len(data), sha, encoding,
              current_user_id())).fetchone()["file_id"]
    job_id = _start_job(conn, target, "MANUAL", file_id)
    if text is None:
        _finish_job(conn, job_id, "FAIL", 0, 0, "파일 인코딩 감지 실패",
                    "UTF-8 · CP949 로 읽을 수 없는 파일입니다. 텍스트 로그 파일인지 확인하십시오.")
        return {"fileId": file_id, "jobId": job_id, "status": "FAIL", "collectedCount": 0, "duplicateCount": 0}
    collected, duplicates = ingest(conn, target, job_id, text.splitlines(), now, None, log_type_code)
    _finish_job(conn, job_id, "SUCCESS", collected, duplicates)
    return {"fileId": file_id, "jobId": job_id, "status": "SUCCESS", "collectedCount": collected,
            "duplicateCount": duplicates}


def _decode(data):
    for enc in ENCODINGS:
        try:
            return data.decode(enc), "UTF-8" if enc.startswith("utf") else "CP949"
        except UnicodeDecodeError:
            continue
    return None, None


def _safe_name(name):
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)[-80:] or "upload.log"


# ───────────── REST API 수집 (No 40) ─────────────

def credential_env_name(ref):
    """api_credential_ref(비밀 저장소 키 이름) → 토큰을 넣어 둘 환경변수 이름. 예: vault:siem/api-gw-token → SIEM_SECRET_VAULT_SIEM_API_GW_TOKEN"""
    return "SIEM_SECRET_" + re.sub(r"[^A-Za-z0-9]+", "_", ref).strip("_").upper()


def run_rest(target_id, trigger="AUTO", timeout=30):
    """REST API 로 로그를 가져와 저장. 네트워크 호출은 트랜잭션 밖에서 한다.

    응답 형식: JSON 배열(원소가 문자열이면 그대로, 객체면 한 줄 JSON) 또는 줄 단위 텍스트.
    마지막 수집 시각이 있으면 ?since=<ISO-8601> 를 붙인다.
    """
    with db.transaction() as conn:
        target = _find_target(conn, target_id)
        if target["collect_method"] != "REST_API":
            raise ApiError.bad_request("REST API 수집 대상이 아닙니다.")
        job_id = _start_job(conn, target, trigger)

    url = target["api_url"]
    if target["last_collected_at"]:
        url += ("&" if "?" in url else "?") + "since=" + urllib.request.quote(iso(target["last_collected_at"]))
    headers = {"Accept": "application/json, text/plain"}
    if target["api_credential_ref"]:
        token = os.environ.get(credential_env_name(target["api_credential_ref"]))
        if token:
            headers["Authorization"] = f"Bearer {token}"

    status, cause, message, lines = "SUCCESS", None, None, []
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout) as res:
            body = res.read().decode("utf-8", errors="replace")
        lines = _response_lines(body)
    except urllib.error.HTTPError as e:
        status, cause = "FAIL", ("REST API 인증 실패" if e.code in (401, 403) else "REST API 오류 응답")
        message = f"HTTP {e.code} {e.reason}"
    except TimeoutError:
        status, cause, message = "FAIL", "REST API 응답 시간 초과", f"{timeout}초 안에 응답이 없습니다."
    except (urllib.error.URLError, OSError, ValueError) as e:
        status, cause, message = "FAIL", "REST API 연결 실패", str(getattr(e, "reason", e))

    with db.transaction() as conn:
        collected = duplicates = 0
        if lines:
            collected, duplicates = ingest(conn, target, job_id, lines, now_utc())
        _finish_job(conn, job_id, status, collected, duplicates, cause, message)
    return {"jobId": job_id, "status": status, "collectedCount": collected, "duplicateCount": duplicates,
            "errorCause": cause, "errorMessage": message}


def _response_lines(body):
    body = body.strip()
    if body.startswith("["):
        data = json.loads(body)
        return [x if isinstance(x, str) else json.dumps(x, ensure_ascii=False, separators=(",", ":")) for x in data]
    return body.splitlines()


def due_rest_targets(conn, at):
    """이 분(KST)에 cron 이 맞는 REST API 대상."""
    rows = conn.execute("SELECT target_id, name, collect_cron FROM collect_target "
                        "WHERE collect_method = 'REST_API' AND is_active AND deleted_at IS NULL").fetchall()
    due = []
    for r in rows:
        try:
            if Cron(r["collect_cron"] or "0 2 * * *").matches(at.astimezone(KST)):
                due.append(r)
        except ValueError:
            log.warning("수집 대상 %s 의 cron 형식 오류: %s", r["name"], r["collect_cron"])
    return due


class Cron:
    """5필드 cron(분 시 일 월 요일). *, 숫자, 목록(,), 범위(-), 간격(/) 지원. 요일 0=일요일."""

    _RANGES = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 6))

    def __init__(self, expr):
        parts = (expr or "").split()
        if len(parts) != 5:
            raise ValueError("'분 시 일 월 요일' 5개 필드가 필요합니다")
        self.sets = [self._field(p, lo, hi) for p, (lo, hi) in zip(parts, self._RANGES)]

    @staticmethod
    def _field(text, lo, hi):
        values = set()
        for part in text.split(","):
            step = 1
            if "/" in part:
                part, step_text = part.split("/", 1)
                step = int(step_text)
                if step <= 0:
                    raise ValueError(f"간격 오류: {text}")
            if part == "*":
                start, end = lo, hi
            elif "-" in part:
                start, end = (int(x) for x in part.split("-", 1))
            else:
                start = end = int(part)
            if not (lo <= start <= hi and lo <= end <= hi and start <= end):
                raise ValueError(f"범위 오류: {text}")
            values.update(range(start, end + 1, step))
        return values

    def matches(self, t):
        dow = (t.weekday() + 1) % 7  # 파이썬 월=0 → cron 일=0
        return (t.minute in self.sets[0] and t.hour in self.sets[1] and t.day in self.sets[2]
                and t.month in self.sets[3] and dow in self.sets[4])


# ───────────── 수집 상태 · 이력 (No 45–54) ─────────────

def stats(conn, start, end):
    """대상별 수집 건수 (No 46–47). 기간은 KST 날짜, 비우면 최근 7일."""
    clauses, args = [], []
    date_clauses("r.received_at", start, end, clauses, args)
    if not clauses:
        clauses.append("r.received_at >= now() - interval '7 days'")
    rows = conn.execute(
        f"""
        SELECT t.target_id, t.name, t.collect_method, t.deleted_at IS NOT NULL AS deleted, count(r.*) AS cnt
          FROM collect_target t
          LEFT JOIN raw_log r ON r.target_id = t.target_id AND {' AND '.join(clauses)}
         GROUP BY t.target_id
        HAVING count(r.*) > 0 OR t.deleted_at IS NULL
         ORDER BY cnt DESC, t.target_id
        """, args).fetchall()
    jobs = conn.execute(
        f"""
        SELECT count(*) FILTER (WHERE status = 'FAIL') AS fail, count(*) FILTER (WHERE status = 'PARTIAL') AS partial,
               coalesce(sum(duplicate_count), 0) AS dup
          FROM collect_job r WHERE {' AND '.join(c.replace('received_at', 'started_at') for c in clauses)}
        """, args).fetchone()
    return {
        "total": sum(r["cnt"] for r in rows),
        "failCount": jobs["fail"],
        "partialCount": jobs["partial"],
        "duplicateCount": jobs["dup"],
        "targets": [{"targetId": r["target_id"], "name": r["name"], "collectMethod": r["collect_method"],
                     "deleted": r["deleted"], "count": r["cnt"]} for r in rows],
    }


_JOB_SELECT = """
    SELECT j.*, t.name AS target_name, f.original_name
      FROM collect_job j
      JOIN collect_target t ON t.target_id = j.target_id
      LEFT JOIN upload_file f ON f.file_id = j.file_id
"""


def _job_response(r):
    return {
        "jobId": r["job_id"],
        "targetId": r["target_id"],
        "targetName": r["target_name"],
        "collectMethod": r["collect_method"],
        "collectMethodLabel": METHOD_LABELS.get(r["collect_method"], r["collect_method"]),
        "triggerType": r["trigger_type"],
        "fileName": r["original_name"],
        "startedAt": iso(r["started_at"]),
        "finishedAt": iso(r["finished_at"]),
        "status": r["status"],
        "collectedCount": r["collected_count"],
        "duplicateCount": r["duplicate_count"],
        "errorCause": r["error_cause"],
        "errorMessage": r["error_message"],
    }


def jobs(conn, target_id=None, status=None, start=None, end=None, errors_only=False, page=0, size=50):
    """수집 이력 조회 · 검색 (No 50–54, 최신순) / 수집 오류 (No 48–49, errors_only)."""
    page, size = paging(page, size)
    clauses, args = [], []
    if target_id is not None:
        clauses.append("j.target_id = %s")
        args.append(target_id)
    if status:
        if status not in JOB_STATUSES:
            raise ApiError.bad_request(f"알 수 없는 수집 결과입니다: {status}")
        clauses.append("j.status = %s")
        args.append(status)
    if errors_only:
        clauses.append("j.status IN ('FAIL', 'PARTIAL')")
    date_clauses("j.started_at", start, end, clauses, args)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    total = conn.execute(f"SELECT count(*) AS n FROM collect_job j{where}", args).fetchone()["n"]
    rows = conn.execute(f"{_JOB_SELECT}{where} ORDER BY j.started_at DESC, j.job_id DESC LIMIT %s OFFSET %s",
                        [*args, size, page * size]).fetchall()
    return page_result([_job_response(r) for r in rows], total, page, size)
