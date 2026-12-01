"""로그 파싱 · 정규화 엔진 (WBS 3.5 · LG_01_03 · LG_01_05 · No 74–85).

기능-테이블 매핑 '파싱 · 정규화': C parse_result · normalized_event / R parse_rule · event_type · raw_log
                                  U raw_log(parse_status)

1건 처리 순서
  1. 로그 형식 분석: 활성 파싱 규칙을 priority 오름차순으로 match_pattern 과 비교 → 첫 일치 규칙 (No 75–76)
  2. 필드 추출: extract_pattern 의 named group → field_mapping 으로 표준 필드에 매핑 (No 77–78)
  3. 발생 시각 · 호스트: Syslog 머리(예: "Nov 16 15:33:41 bastion ...") 또는 time 그룹 · ISO-8601
  4. 이벤트 유형: 규칙의 event_type_code, 없으면 추출 값 · 원문으로 판별
  5. 공통 형식(JSON)으로 normalized_event 저장 (No 82–83), 결과는 parse_result 에 시도 회차와 함께 기록 (LG_01_05)

실패 사유: NO_MATCHING_RULE / TIME_FORMAT / MISSING_FIELD / UNKNOWN_EVENT_TYPE (명세서 TB_12 예시 + 이벤트 유형 판별 실패)
"""
import ipaddress
import logging
import re
import threading
from datetime import datetime, timedelta

from . import db
from .common import KST, ApiError, truncate

log = logging.getLogger(__name__)

SERVICE_CODE = "PARSER"
VERSION = "0.1.0"
CATEGORIES = {
    "SSH_AUTH": "SSH 인증 로그",
    "SYSTEM_EVENT": "시스템 이벤트 로그",
    "ACCOUNT_CHANGE": "사용자 및 권한 변경 로그",
    "NETWORK_FW": "네트워크 및 방화벽 로그",
    "WEB_ACCESS": "웹 접근 로그",
}

# Syslog(RFC 3164) 머리: 시각(연도 없음) + 호스트
SYSLOG_HEAD = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})\s+(?P<host>[^\s:]+)\s")
ISO_TS = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")

STANDARD_FIELDS = ("source_ip", "dest_ip", "dest_port", "user_account", "host_name", "event_type_code")

# 추출 값 → 이벤트 유형 (규칙에 이벤트 유형이 고정되지 않은 경우)
EVENT_TYPE_ALIASES = {
    "useradd": "user_created", "userdel": "user_deleted", "usermod": "usermod",
    "ACCEPT": "fw_allow", "DROP": "fw_deny", "REJECT": "fw_deny",
}
# 원문 문구 → 이벤트 유형 (감사 서비스 등 값 매핑이 없는 규칙)
EVENT_TYPE_KEYWORDS = [
    (re.compile(r"Stopped (Security Auditing Service|auditd)", re.I), "auditd_stopped"),
    (re.compile(r"auditctl.*rule (deleted|added)|audit rule", re.I), "audit_rule_changed"),
]
# 기본 목적지 (원문에 없고 수집 대상 장비 자신이 목적지인 경우)
DEFAULT_DEST_PORT = {"SSH_AUTH": 22}


class ParseError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.reason = truncate(f"{code}: {message}", 200)


# ───────────── 규칙 ─────────────

class CompiledParseRule:
    def __init__(self, row):
        self.row = row
        self.rule_id = row["parse_rule_id"]
        self.category = row["category"]
        self.match = re.compile(row["match_pattern"])
        self.extract = re.compile(row["extract_pattern"])
        self.mapping = row["field_mapping"] or {}


def load_rules(conn, category=None):
    sql = "SELECT * FROM parse_rule WHERE is_active"
    args = []
    if category:
        sql += " AND category = %s"
        args.append(category)
    compiled = []
    for r in conn.execute(sql + " ORDER BY priority, parse_rule_id", args).fetchall():
        try:
            compiled.append(CompiledParseRule(r))
        except re.error as e:
            log.error("파싱 규칙 #%s '%s' 정규식 오류로 건너뜀: %s", r["parse_rule_id"], r["name"], e)
    return compiled


def known_event_types(conn):
    return {r["event_type_code"]: r["log_type_code"]
            for r in conn.execute("SELECT event_type_code, log_type_code FROM event_type").fetchall()}


# ───────────── 1건 파싱 ─────────────

def parse_one(raw, rules, event_types, target):
    """raw_log 1건 → (적용 규칙, 정규화 이벤트 dict). 실패 시 ParseError (적용 규칙은 e.rule_id)."""
    message = raw["raw_message"]
    rule = next((r for r in rules if r.match.search(message)), None)
    if rule is None:
        raise _fail(None, "NO_MATCHING_RULE", "일치하는 파싱 규칙 없음")

    m = rule.extract.search(message)
    if m is None:
        raise _fail(rule, "MISSING_FIELD", "필드 추출 패턴과 일치하지 않음")
    groups = {k: v for k, v in m.groupdict().items() if v is not None}

    fields, extra = {}, {}
    for group, std in rule.mapping.items():
        if group not in groups:
            continue
        value = groups[group]
        if std.startswith("extra."):
            extra[std[len("extra."):]] = _number(value)
        elif std in STANDARD_FIELDS:
            fields[std] = value

    event_time, host = _event_time(rule, message, groups, raw["received_at"])
    host = fields.get("host_name") or host or target["name"]

    # 이벤트 유형
    etype = rule.row["event_type_code"] or fields.get("event_type_code")
    etype = EVENT_TYPE_ALIASES.get(etype, etype)
    if etype is None and rule.category == "WEB_ACCESS":
        status = extra.get("status")
        etype = {403: "http_403", 404: "http_404"}.get(status, "http_access") if status is not None else None
    if etype is None:
        etype = next((code for pattern, code in EVENT_TYPE_KEYWORDS if pattern.search(message)), None)
    if etype is None or etype not in event_types:
        raise _fail(rule, "UNKNOWN_EVENT_TYPE", f"이벤트 유형 판별 실패({etype or '-'})")

    source_ip = _ip(fields.get("source_ip"))
    dest_ip = _ip(fields.get("dest_ip"))
    dest_port = _port(fields.get("dest_port"))
    if rule.category in ("SSH_AUTH", "WEB_ACCESS") and dest_ip is None and rule.mapping.get("src_ip") == "source_ip":
        dest_ip = target["ip"]  # 수집 대상 장비 자신이 접속 목적지
        dest_port = dest_port or DEFAULT_DEST_PORT.get(rule.category)
    if "src_ip" in rule.mapping and source_ip is None:
        raise _fail(rule, "MISSING_FIELD", "출발지 IP 추출 실패")

    log_type = event_types[etype] or rule.row["log_type_code"]
    user = truncate(fields.get("user_account"), 100)
    event = {
        "event_time": event_time,
        "log_type_code": log_type,
        "event_type_code": etype,
        "source_ip": source_ip,
        "dest_ip": dest_ip,
        "dest_port": dest_port,
        "user_account": user,
        "host_name": truncate(host, 100),
        "extra": extra or None,
    }
    return rule, event


def _fail(rule, code, message):
    e = ParseError(code, message)
    e.rule_id = rule.rule_id if rule else None
    return e


def _number(value):
    return int(value) if isinstance(value, str) and value.isdigit() and len(value) < 10 else value


def _ip(value):
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _port(value):
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


def _event_time(rule, message, groups, received_at):
    """발생 시각(UTC) · 호스트. 시간대가 없는 원문은 KST 로 본다 (명세서 '시간 기준')."""
    fmt = rule.row["time_format"] or "%b %d %H:%M:%S"
    head = SYSLOG_HEAD.match(message)
    host = head.group("host") if head else None
    try:
        if "time" in groups and fmt not in ("ISO8601",):
            t = datetime.strptime(groups["time"], fmt)
        elif fmt == "ISO8601":
            m = ISO_TS.search(message)
            if not m:
                raise ValueError("ISO-8601 시각 없음")
            t = datetime.fromisoformat(m.group(0).replace("Z", "+00:00"))
        else:
            if head is None:
                raise ValueError("Syslog 시각 없음")
            t = datetime.strptime(head.group("ts").replace("  ", " "), "%b %d %H:%M:%S")
    except ValueError as e:
        raise _fail(rule, "TIME_FORMAT", f"발생 시각 형식 오류({fmt})") from e

    if t.tzinfo is None:
        local_received = received_at.astimezone(KST)
        if t.year == 1900:  # Syslog 는 연도가 없다 → 수신 연도, 수신보다 하루 넘게 미래면 전년도
            t = t.replace(year=local_received.year)
            if t.replace(tzinfo=KST) > local_received + timedelta(days=1):
                t = t.replace(year=t.year - 1)
        t = t.replace(tzinfo=KST)
    return t, host


# ───────────── 저장 ─────────────

def parse_batch(conn, raw_rows, category=None):
    """raw_log 행 목록 파싱 → parse_result · normalized_event 저장 · raw_log.parse_status 갱신. 결과 건수."""
    if not raw_rows:
        return {"total": 0, "success": 0, "fail": 0}
    rules = load_rules(conn, category)
    event_types = known_event_types(conn)
    targets = {r["target_id"]: r for r in conn.execute(
        "SELECT target_id, name, host(ip_address) AS ip FROM collect_target").fetchall()}
    attempts = {r["raw_log_id"]: r["n"] for r in conn.execute(
        "SELECT raw_log_id, max(attempt_no) AS n FROM parse_result WHERE raw_log_id = ANY(%s) GROUP BY raw_log_id",
        ([r["raw_log_id"] for r in raw_rows],)).fetchall()}

    results, events, statuses = [], [], []
    success = 0
    for raw in raw_rows:
        attempt = attempts.get(raw["raw_log_id"], 0) + 1
        target = targets.get(raw["target_id"]) or {"name": None, "ip": None}
        try:
            rule, e = parse_one(raw, rules, event_types, target)
        except ParseError as err:
            results.append((raw["raw_log_id"], raw["received_at"], err.rule_id, "FAIL", err.reason, attempt))
            statuses.append(("FAIL", raw["raw_log_id"], raw["received_at"]))
            continue
        success += 1
        results.append((raw["raw_log_id"], raw["received_at"], rule.rule_id, "SUCCESS", None, attempt))
        statuses.append(("SUCCESS", raw["raw_log_id"], raw["received_at"]))
        events.append((e, raw))

    with conn.cursor() as cur:
        cur.executemany(
            """
            INSERT INTO parse_result (raw_log_id, raw_received_at, parse_rule_id, status, fail_reason, attempt_no)
            VALUES (%s, %s, %s, %s, %s, %s)
            """, results)
        cur.executemany("UPDATE raw_log SET parse_status = %s WHERE raw_log_id = %s AND received_at = %s", statuses)
        cur.executemany(
            """
            INSERT INTO normalized_event (event_time, raw_log_id, raw_received_at, target_id, log_type_code,
                                          event_type_code, source_ip, dest_ip, dest_port, user_account, host_name,
                                          extra, normalized_json)
            VALUES (%s, %s, %s, %s, %s, %s, %s::inet, %s::inet, %s, %s, %s, %s, %s)
            """,
            [(e["event_time"], raw["raw_log_id"], raw["received_at"], raw["target_id"], e["log_type_code"],
              e["event_type_code"], e["source_ip"], e["dest_ip"], e["dest_port"], e["user_account"],
              e["host_name"], db.jsonb(e["extra"]), db.jsonb(normalized_json(e))) for e, raw in events])
    return {"total": len(raw_rows), "success": success, "fail": len(raw_rows) - success}


def normalized_json(e):
    """공통 형식(JSON) 문서 — 정규화 결과 전체 (No 83)."""
    return {
        "event_time": e["event_time"].isoformat(),
        "log_type": e["log_type_code"],
        "event_type": e["event_type_code"],
        "source_ip": e["source_ip"],
        "dest_ip": e["dest_ip"],
        "dest_port": e["dest_port"],
        "user_account": e["user_account"],
        "host_name": e["host_name"],
        "extra": e["extra"],
    }


_RAW_COLUMNS = "raw_log_id, received_at, target_id, log_type_code, raw_message"


def parse_pending(conn, limit):
    """수집 직후 자동 파싱: PENDING 원본 로그를 오래된 순으로."""
    rows = conn.execute(
        f"SELECT {_RAW_COLUMNS} FROM raw_log WHERE parse_status = 'PENDING' ORDER BY received_at, raw_log_id "
        "LIMIT %s FOR UPDATE SKIP LOCKED", (limit,)).fetchall()
    return parse_batch(conn, rows)


def reparse(conn, raw_log_ids=None, category=None, failed_only=True, limit=5000):
    """사용자가 선택한 원본 로그(또는 파싱 실패 전체)를 다시 파싱 (LG_01_03 · 실패분 수동 재시도).

    이미 정규화된 로그를 다시 파싱하면 정규화 이벤트가 중복되므로 SUCCESS 로그는 건너뛴다.
    """
    if category is not None and category not in CATEGORIES:
        raise ApiError.bad_request(f"알 수 없는 분석 카테고리입니다: {category}")
    sql = f"SELECT {_RAW_COLUMNS} FROM raw_log WHERE parse_status <> 'SUCCESS'"
    args = []
    if raw_log_ids:
        sql += " AND raw_log_id = ANY(%s)"
        args.append(list(raw_log_ids))
    elif failed_only:
        sql += " AND parse_status = 'FAIL'"
    rows = conn.execute(sql + " ORDER BY received_at LIMIT %s FOR UPDATE", [*args, limit]).fetchall()
    return parse_batch(conn, rows, category)


def heartbeat(status, message):
    try:
        with db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO service_status (service_code, name, status, version, message, last_heartbeat_at)
                VALUES (%s, '파싱 엔진', %s, %s, %s, now())
                ON CONFLICT (service_code) DO UPDATE
                   SET status = EXCLUDED.status, version = EXCLUDED.version,
                       message = EXCLUDED.message, last_heartbeat_at = EXCLUDED.last_heartbeat_at
                """, (SERVICE_CODE, status, VERSION, truncate(message, 300)))
    except Exception as e:  # noqa: BLE001 — 상태 기록 실패가 파싱을 멈추면 안 된다
        log.warning("service_status 갱신 실패: %s", e)


class ParseScheduler:
    """PENDING 원본 로그를 interval 초마다 파싱하는 백그라운드 스레드."""

    def __init__(self, interval_sec, batch_size):
        self.interval_sec = interval_sec
        self.batch_size = batch_size
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="parse-scheduler", daemon=True)

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _loop(self):
        if self._stop.wait(3):
            return
        while True:
            try:
                with db.transaction() as conn:
                    result = parse_pending(conn, self.batch_size)
                    pending = conn.execute(
                        "SELECT count(*) AS n FROM raw_log WHERE parse_status = 'PENDING'").fetchone()["n"]
                if result["total"]:
                    log.info("파싱 %d건 (성공 %d · 실패 %d)", result["total"], result["success"], result["fail"])
                heartbeat("UP", f"대기 {pending}건 (PENDING)")
                if pending and result["total"] == self.batch_size:
                    continue  # 밀린 로그가 있으면 바로 다음 묶음
            except Exception as e:  # noqa: BLE001
                log.exception("파싱 엔진 실행 실패")
                heartbeat("DEGRADED", f"파싱 실패: {e}")
            if self._stop.wait(self.interval_sec):
                return
