"""로그 조회 및 파싱 · 정규화 결과 조회 (WBS 3.4–3.5 · LG_01_04–05 · No 55–85).

기능-테이블 매핑
  원본 로그 조회 (55–63)     R raw_log · collect_target
  정규화 로그 조회 (64–73)   R normalized_event · raw_log
  파싱 오류 · 결과 (79–85)   R parse_result · raw_log · parse_rule

raw_log · parse_result · normalized_event 는 월 파티션 테이블이라 조인 시 파티션 키(received_at, event_time)를 함께 건다.
"""
import ipaddress

from .common import SEVERITIES, ApiError, date_clauses, iso, page_result, paging
from .parser import CATEGORIES

PARSE_STATUSES = ("PENDING", "SUCCESS", "FAIL")
PREVIEW = 300


# ───────────── 원본 로그 (No 56–63) ─────────────

def raw_search(conn, start=None, end=None, target_id=None, log_type=None, parse_status=None, keyword=None,
               page=0, size=50):
    """기간별 · 수집 대상별 · 로그 유형별 검색 (No 57–60), 최신 수집순."""
    page, size = paging(page, size)
    clauses, args = [], []
    date_clauses("r.received_at", start, end, clauses, args)
    if target_id is not None:
        clauses.append("r.target_id = %s")
        args.append(target_id)
    if log_type:
        clauses.append("r.log_type_code = %s")
        args.append(log_type)
    if parse_status:
        if parse_status not in PARSE_STATUSES:
            raise ApiError.bad_request(f"알 수 없는 파싱 상태입니다: {parse_status}")
        clauses.append("r.parse_status = %s")
        args.append(parse_status)
    if keyword:
        clauses.append("r.raw_message ILIKE %s")
        args.append(f"%{_escape_like(keyword)}%")
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    total = conn.execute(f"SELECT count(*) AS n FROM raw_log r{where}", args).fetchone()["n"]
    rows = conn.execute(
        f"""
        SELECT r.raw_log_id, r.received_at, r.target_id, t.name AS target_name, r.log_type_code,
               lt.name AS log_type_name, host(r.sender_ip) AS sender_ip, r.parse_status,
               left(r.raw_message, {PREVIEW}) AS preview, length(r.raw_message) AS length
          FROM raw_log r
          JOIN collect_target t ON t.target_id = r.target_id
          LEFT JOIN log_type lt ON lt.log_type_code = r.log_type_code
          {where}
         ORDER BY r.received_at DESC, r.raw_log_id DESC LIMIT %s OFFSET %s
        """, [*args, size, page * size]).fetchall()
    return page_result([{
        "rawLogId": r["raw_log_id"],
        "receivedAt": iso(r["received_at"]),
        "targetId": r["target_id"],
        "targetName": r["target_name"],
        "logTypeCode": r["log_type_code"],
        "logTypeName": r["log_type_name"],
        "senderIp": r["sender_ip"],
        "parseStatus": r["parse_status"],
        "preview": r["preview"],
        "truncated": r["length"] > PREVIEW,
    } for r in rows], total, page, size)


def raw_detail(conn, raw_log_id):
    """로그 원문 · 수집 시간 · 수집 대상 정보 (No 61–63) + 파싱 시도 이력 + 정규화 이벤트 연결."""
    r = conn.execute(
        """
        SELECT r.*, host(r.sender_ip) AS sender, t.name AS target_name, host(t.ip_address) AS target_ip,
               t.collect_method, lt.name AS log_type_name, j.trigger_type, f.original_name
          FROM raw_log r
          JOIN collect_target t ON t.target_id = r.target_id
          LEFT JOIN log_type lt ON lt.log_type_code = r.log_type_code
          LEFT JOIN collect_job j ON j.job_id = r.job_id
          LEFT JOIN upload_file f ON f.file_id = j.file_id
         WHERE r.raw_log_id = %s
        """, (raw_log_id,)).fetchone()
    if r is None:
        raise ApiError.not_found("원본 로그")
    attempts = conn.execute(
        """
        SELECT pr.*, p.name AS rule_name FROM parse_result pr LEFT JOIN parse_rule p ON p.parse_rule_id = pr.parse_rule_id
         WHERE pr.raw_log_id = %s AND pr.raw_received_at = %s ORDER BY pr.attempt_no
        """, (raw_log_id, r["received_at"])).fetchall()
    event = conn.execute("SELECT event_id FROM normalized_event WHERE raw_log_id = %s AND raw_received_at = %s",
                         (raw_log_id, r["received_at"])).fetchone()
    return {
        "rawLogId": r["raw_log_id"],
        "receivedAt": iso(r["received_at"]),
        "targetId": r["target_id"],
        "targetName": r["target_name"],
        "targetIp": r["target_ip"],
        "collectMethod": r["collect_method"],
        "triggerType": r["trigger_type"],
        "fileName": r["original_name"],
        "jobId": r["job_id"],
        "logTypeCode": r["log_type_code"],
        "logTypeName": r["log_type_name"],
        "senderIp": r["sender"],
        "parseStatus": r["parse_status"],
        "dedupHash": r["dedup_hash"],
        "raw": r["raw_message"],
        "parseAttempts": [_attempt(a) for a in attempts],
        "eventId": event["event_id"] if event else None,
    }


def _attempt(a):
    return {
        "parseResultId": a["parse_result_id"],
        "createdAt": iso(a["created_at"]),
        "attemptNo": a["attempt_no"],
        "status": a["status"],
        "failReason": a["fail_reason"],
        "parseRuleId": a["parse_rule_id"],
        "parseRuleName": a.get("rule_name"),
    }


# ───────────── 정규화 이벤트 (No 64–73) ─────────────

EVENT_COLUMNS = """
    e.event_id, e.event_time, e.raw_log_id, e.raw_received_at, e.target_id, t.name AS target_name,
    e.log_type_code, lt.name AS log_type_name, e.event_type_code, et.name AS event_type_name,
    host(e.source_ip) AS source_ip, host(e.dest_ip) AS dest_ip, e.dest_port, e.user_account, e.host_name,
    e.severity, e.extra
"""
EVENT_FROM = """
      FROM normalized_event e
      JOIN collect_target t ON t.target_id = e.target_id
      LEFT JOIN log_type lt ON lt.log_type_code = e.log_type_code
      LEFT JOIN event_type et ON et.event_type_code = e.event_type_code
"""


def event_item(r):
    return {
        "eventId": r["event_id"],
        "eventTime": iso(r["event_time"]),
        "rawLogId": r["raw_log_id"],
        "targetId": r["target_id"],
        "targetName": r["target_name"],
        "logTypeCode": r["log_type_code"],
        "logTypeName": r["log_type_name"],
        "eventTypeCode": r["event_type_code"],
        "eventTypeName": r["event_type_name"],
        "sourceIp": r["source_ip"],
        "destIp": r["dest_ip"],
        "destPort": r["dest_port"],
        "userAccount": r["user_account"],
        "hostName": r["host_name"],
        "severity": r["severity"],
        "extra": r["extra"],
    }


def event_search(conn, start=None, end=None, event_type=None, log_type=None, source_ip=None, severity=None,
                 user_account=None, target_id=None, page=0, size=50):
    """이벤트 목록 · 검색 (No 65–70). 시간순(최신) 정렬 · 페이지 단위."""
    page, size = paging(page, size)
    clauses, args = [], []
    date_clauses("e.event_time", start, end, clauses, args)
    if event_type:
        clauses.append("e.event_type_code = %s")
        args.append(event_type)
    if log_type:
        clauses.append("e.log_type_code = %s")
        args.append(log_type)
    if source_ip:
        clauses.append("e.source_ip <<= %s::inet")  # 단일 IP 또는 대역(CIDR)
        args.append(_inet(source_ip, "출발지 IP"))
    if severity:
        if severity not in SEVERITIES:
            raise ApiError.bad_request(f"알 수 없는 위험 등급입니다: {severity}")
        clauses.append("e.severity = %s")  # 등급이 부여된 이벤트만 (No 70)
        args.append(severity)
    if user_account:
        clauses.append("e.user_account = %s")
        args.append(user_account)
    if target_id is not None:
        clauses.append("e.target_id = %s")
        args.append(target_id)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    total = conn.execute(f"SELECT count(*) AS n FROM normalized_event e{where}", args).fetchone()["n"]
    rows = conn.execute(
        f"SELECT {EVENT_COLUMNS} {EVENT_FROM} {where} ORDER BY e.event_time DESC, e.event_id DESC LIMIT %s OFFSET %s",
        [*args, size, page * size]).fetchall()
    return page_result([event_item(r) for r in rows], total, page, size)


def event_detail(conn, event_id):
    """정규화된 필드 확인 · 원본 로그와 비교 (No 71–73)."""
    r = conn.execute(f"SELECT {EVENT_COLUMNS}, e.normalized_json {EVENT_FROM} WHERE e.event_id = %s",
                     (event_id,)).fetchone()
    if r is None:
        raise ApiError.not_found("정규화 이벤트")
    raw = conn.execute("SELECT raw_message FROM raw_log WHERE raw_log_id = %s AND received_at = %s",
                       (r["raw_log_id"], r["raw_received_at"])).fetchone()
    rule = conn.execute(
        """
        SELECT p.parse_rule_id, p.name, p.category FROM parse_result pr JOIN parse_rule p ON p.parse_rule_id = pr.parse_rule_id
         WHERE pr.raw_log_id = %s AND pr.raw_received_at = %s AND pr.status = 'SUCCESS'
         ORDER BY pr.attempt_no DESC LIMIT 1
        """, (r["raw_log_id"], r["raw_received_at"])).fetchone()
    threats = conn.execute(
        """
        SELECT t.threat_id, t.threat_no, t.severity, d.name AS rule_name
          FROM threat_event_link l JOIN threat_event t ON t.threat_id = l.threat_id
          LEFT JOIN detection_rule d ON d.rule_id = t.rule_id
         WHERE l.event_id = %s ORDER BY t.threat_id
        """, (event_id,)).fetchall()
    return {
        **event_item(r),
        "normalized": r["normalized_json"],
        "raw": raw["raw_message"] if raw else None,
        "parseRule": None if rule is None else {
            "parseRuleId": rule["parse_rule_id"], "name": rule["name"],
            "category": rule["category"], "categoryName": CATEGORIES.get(rule["category"])},
        "threats": [{"threatId": t["threat_id"], "threatNo": t["threat_no"], "severity": t["severity"],
                     "ruleName": t["rule_name"]} for t in threats],
    }


# ───────────── 파싱 결과 · 오류 (No 79–80, 84–85 · LG_01_05) ─────────────

def parse_summary(conn, start=None, end=None):
    clauses, args = [], []
    date_clauses("received_at", start, end, clauses, args)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    row = conn.execute(
        f"""
        SELECT count(*) AS total, count(*) FILTER (WHERE parse_status = 'SUCCESS') AS success,
               count(*) FILTER (WHERE parse_status = 'FAIL') AS fail,
               count(*) FILTER (WHERE parse_status = 'PENDING') AS pending
          FROM raw_log{where}
        """, args).fetchone()
    retried = conn.execute(
        "SELECT count(DISTINCT raw_log_id) AS n FROM parse_result WHERE attempt_no > 1 AND status = 'SUCCESS'"
    ).fetchone()["n"]
    return {"total": row["total"], "success": row["success"], "fail": row["fail"], "pending": row["pending"],
            "retriedSuccess": retried}


def parse_results(conn, status=None, start=None, end=None, latest_failures=False, page=0, size=50):
    """변환 결과 조회 (No 85) · 파싱 실패 로그 조회 (No 80: 현재 FAIL 인 로그의 마지막 시도와 사유)."""
    page, size = paging(page, size)
    clauses, args = [], []
    if latest_failures:
        clauses.append("r.parse_status = 'FAIL'")
        clauses.append("pr.attempt_no = (SELECT max(attempt_no) FROM parse_result x WHERE x.raw_log_id = pr.raw_log_id)")
    if status:
        if status not in ("SUCCESS", "FAIL"):
            raise ApiError.bad_request(f"알 수 없는 결과입니다: {status}")
        clauses.append("pr.status = %s")
        args.append(status)
    date_clauses("pr.created_at", start, end, clauses, args)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    base = """
          FROM parse_result pr
          JOIN raw_log r ON r.raw_log_id = pr.raw_log_id AND r.received_at = pr.raw_received_at
          JOIN collect_target t ON t.target_id = r.target_id
          LEFT JOIN parse_rule p ON p.parse_rule_id = pr.parse_rule_id
    """
    total = conn.execute(f"SELECT count(*) AS n {base}{where}", args).fetchone()["n"]
    rows = conn.execute(
        f"""
        SELECT pr.*, p.name AS rule_name, r.target_id, t.name AS target_name, r.parse_status,
               left(r.raw_message, {PREVIEW}) AS preview
          {base}{where}
         ORDER BY pr.created_at DESC, pr.parse_result_id DESC LIMIT %s OFFSET %s
        """, [*args, size, page * size]).fetchall()
    return page_result([{
        **_attempt(r),
        "rawLogId": r["raw_log_id"],
        "targetName": r["target_name"],
        "currentStatus": r["parse_status"],
        "preview": r["preview"],
    } for r in rows], total, page, size)


def parse_rules(conn):
    """로그 형식 분석에 쓰는 파싱 규칙 (No 75–78)."""
    rows = conn.execute(
        """
        SELECT p.*, (SELECT count(*) FROM parse_result pr WHERE pr.parse_rule_id = p.parse_rule_id
                                                              AND pr.status = 'SUCCESS') AS applied
          FROM parse_rule p ORDER BY p.priority, p.parse_rule_id
        """).fetchall()
    return [{
        "parseRuleId": r["parse_rule_id"],
        "name": r["name"],
        "category": r["category"],
        "categoryName": CATEGORIES.get(r["category"], r["category"]),
        "logTypeCode": r["log_type_code"],
        "matchPattern": r["match_pattern"],
        "extractPattern": r["extract_pattern"],
        "fieldMapping": r["field_mapping"],
        "eventTypeCode": r["event_type_code"],
        "timeFormat": r["time_format"],
        "priority": r["priority"],
        "active": r["is_active"],
        "appliedCount": r["applied"],
        "updatedAt": iso(r["updated_at"]),
    } for r in rows]


def _inet(value, label):
    try:
        return str(ipaddress.ip_network(value.strip(), strict=False))
    except ValueError:
        raise ApiError.bad_request(f"{label} 형식을 확인하세요: {value}") from None


def _escape_like(s):
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
