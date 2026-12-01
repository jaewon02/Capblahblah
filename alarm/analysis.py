"""로그 분석 및 위험 등급 관리 (WBS 3.7 · No 86–116).

기능-테이블 매핑
  이벤트 분석 · 연관 · 3줄 요약 (87–96)   R threat_event · threat_event_link · normalized_event / U threat_event(flow_summary)
  등급 재정의 (102–111)                    C severity_override · admin_audit_log / R severity_override
                                           U severity_override · threat_event · alert · normalized_event(severity)

위험 등급의 원천은 threat_event.severity (No 99, 가정 · 이슈 #5). normalized_event.severity 는 검색용 반영 값.
"""
from collections import Counter
from datetime import timedelta

from . import events, stats
from .common import (
    AUDIT_APPROVE, AUDIT_CREATE, AUDIT_REJECT, KST, SEVERITIES, ApiError, audit, blank_to_none, current_user,
    date_clauses, iso, page_result, paging,
)
from .logs import EVENT_COLUMNS, EVENT_FROM, event_item

MENU = "로그 분석 · 위험 등급"
OVERRIDE_STATUSES = ("PENDING", "APPROVED", "REJECTED")
RELATED_LIMIT = 100


# ───────────── 이벤트 유형 분류 (No 88–89) ─────────────

def classify(conn, start=None, end=None):
    """정규화 이벤트를 인증 · 시스템 · 네트워크 · 웹 4개 유형으로 분류한 건수와 유형별 상위 이벤트."""
    clauses, args = [], []
    date_clauses("e.event_time", start, end, clauses, args)
    where = (" AND " + " AND ".join(clauses)) if clauses else ""
    by_type = conn.execute(
        f"""
        SELECT lt.log_type_code, lt.name, count(e.event_id) AS cnt
          FROM log_type lt LEFT JOIN normalized_event e ON e.log_type_code = lt.log_type_code{where}
         GROUP BY lt.log_type_code, lt.name, lt.sort_order ORDER BY lt.sort_order
        """, args).fetchall()
    by_event = conn.execute(
        f"""
        SELECT e.log_type_code, e.event_type_code, et.name, et.attack_type, count(*) AS cnt
          FROM normalized_event e LEFT JOIN event_type et ON et.event_type_code = e.event_type_code
         WHERE TRUE{where}
         GROUP BY e.log_type_code, e.event_type_code, et.name, et.attack_type ORDER BY cnt DESC
        """, args).fetchall()
    return [{
        "logTypeCode": t["log_type_code"],
        "name": t["name"],
        "count": t["cnt"],
        "eventTypes": [{"eventTypeCode": e["event_type_code"], "name": e["name"], "attackType": e["attack_type"],
                        "count": e["cnt"]} for e in by_event if e["log_type_code"] == t["log_type_code"]],
    } for t in by_type]


# ───────────── 분석 결과 (No 112–116) ─────────────

_THREAT_SELECT = """
    SELECT t.*, host(t.source_ip) AS src, r.name AS rule_name, r.event_type_code AS rule_event_type,
           r.description AS rule_description, lt.name AS log_type_name, ct.name AS target_name,
           a.alert_id, a.alert_no, a.status AS alert_status, a.is_false_positive,
           (SELECT o.status FROM severity_override o WHERE o.threat_id = t.threat_id
             ORDER BY o.override_id DESC LIMIT 1) AS override_status
      FROM threat_event t
      LEFT JOIN detection_rule r ON r.rule_id = t.rule_id
      LEFT JOIN log_type lt ON lt.log_type_code = t.log_type_code
      LEFT JOIN collect_target ct ON ct.target_id = t.target_id
      LEFT JOIN alert a ON a.threat_id = t.threat_id
"""


def _threat_item(t):
    return {
        "threatId": t["threat_id"],
        "threatNo": t["threat_no"],
        "detectedAt": iso(t["detected_at"]),
        "ruleId": t["rule_id"],
        "ruleName": t["rule_name"],
        "eventTypeCode": t["rule_event_type"],
        "logTypeCode": t["log_type_code"],
        "logTypeName": t["log_type_name"],
        "groupKey": t["group_key"],
        "sourceIp": t["src"],
        "userAccount": t["user_account"],
        "targetName": t["target_name"],
        "eventCount": t["event_count"],
        "severity": t["severity"],
        "originalSeverity": t["original_severity"],
        "cause": t["cause"],
        "flowSummary": t["flow_summary"],
        "summaryGeneratedAt": iso(t["summary_generated_at"]),
        "alertId": t["alert_id"],
        "alertNo": t["alert_no"],
        "alertStatus": t["alert_status"],
        "falsePositive": t["is_false_positive"],
        "overrideStatus": t["override_status"],
    }


def results(conn, start=None, end=None, log_type=None, severity=None, page=0, size=50):
    """이벤트별 분석 결과 (이벤트 유형 · 위험 등급 · 분석 내용) · 기간/유형/위험 등급 필터 (No 113–116)."""
    page, size = paging(page, size)
    clauses, args = [], []
    date_clauses("t.detected_at", start, end, clauses, args)
    if log_type:
        clauses.append("t.log_type_code = %s")
        args.append(log_type)
    if severity:
        _check_severity(severity)
        clauses.append("t.severity = %s")
        args.append(severity)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    total = conn.execute(f"SELECT count(*) AS n FROM threat_event t{where}", args).fetchone()["n"]
    rows = conn.execute(f"{_THREAT_SELECT}{where} ORDER BY t.detected_at DESC, t.threat_id DESC LIMIT %s OFFSET %s",
                        [*args, size, page * size]).fetchall()
    return page_result([_threat_item(r) for r in rows], total, page, size)


def severity_counts(conn, start=None, end=None):
    """위험 등급 조회 (No 100–101): 5단계 등급별 위협 이벤트 건수."""
    clauses, args = [], []
    date_clauses("detected_at", start, end, clauses, args)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    counts = {r["severity"]: r["cnt"] for r in conn.execute(
        f"SELECT severity, count(*) AS cnt FROM threat_event{where} GROUP BY severity", args).fetchall()}
    return [{"severity": s, "count": counts.get(s, 0)} for s in SEVERITIES]


# ───────────── 이벤트 상세 · 연관 분석 (No 90–94) ─────────────

def threat_analysis(conn, threat_id):
    """이벤트 발생 원인 및 정보 (No 91) + 연관 건수 + 재정의 이력."""
    t = _find_threat(conn, threat_id)
    event_types = Counter(r["event_type_code"] for r in conn.execute(
        """
        SELECT e.event_type_code FROM threat_event_link l
          JOIN normalized_event e ON e.event_id = l.event_id AND e.event_time = l.event_time
         WHERE l.threat_id = %s
        """, (threat_id,)).fetchall())
    same_ip = _related_count(conn, "source_ip", t["src"]) if t["src"] else 0
    same_user = _related_count(conn, "user_account", t["user_account"]) if t["user_account"] else 0
    return {
        **_threat_item(t),
        "ruleDescription": t["rule_description"],
        "ruleVersion": t["rule_version"],
        "firstEventTime": iso(t["first_event_time"]),
        "lastEventTime": iso(t["last_event_time"]),
        "evidence": t["evidence"],
        "eventTypes": [{"eventTypeCode": k, "count": v} for k, v in event_types.most_common()],
        "relatedIpEventCount": same_ip,
        "relatedUserEventCount": same_user,
        "overrides": list_overrides(conn, threat_id=threat_id, size=50)["content"],
        # 관련 로그 원문 (No 91) — 최근 5건
        "logs": [{"eventId": r["event_id"], "eventTime": iso(r["event_time"]), "raw": r["raw_message"]}
                 for r in events.related_logs(conn, threat_id, 5)],
        "linkedLogCount": events.count_links(conn, threat_id),
    }


def related(conn, threat_id, by, page=0, size=RELATED_LIMIT):
    """동일 IP · 동일 계정 관련 이벤트 (No 93–94) + 같은 기준의 다른 위협 이벤트."""
    t = _find_threat(conn, threat_id)
    column, value = {"ip": ("source_ip", t["src"]), "account": ("user_account", t["user_account"])}.get(by, (None, None))
    if column is None:
        raise ApiError.bad_request("by 는 ip 또는 account 입니다.")
    page, size = paging(page, size)
    if value is None:
        return {"by": by, "value": None, "events": page_result([], 0, page, size), "threats": []}
    cond = "e.source_ip = %s::inet" if column == "source_ip" else "e.user_account = %s"
    total = conn.execute(f"SELECT count(*) AS n FROM normalized_event e WHERE {cond}", (value,)).fetchone()["n"]
    rows = conn.execute(f"SELECT {EVENT_COLUMNS} {EVENT_FROM} WHERE {cond} "
                        "ORDER BY e.event_time DESC, e.event_id DESC LIMIT %s OFFSET %s",
                        (value, size, page * size)).fetchall()
    tcond = "t.source_ip = %s::inet" if column == "source_ip" else "t.user_account = %s"
    threats = conn.execute(f"{_THREAT_SELECT} WHERE {tcond} AND t.threat_id <> %s ORDER BY t.detected_at DESC",
                           (value, threat_id)).fetchall()
    return {"by": by, "value": value, "events": page_result([event_item(r) for r in rows], total, page, size),
            "threats": [_threat_item(r) for r in threats]}


def _related_count(conn, column, value):
    cond = "source_ip = %s::inet" if column == "source_ip" else "user_account = %s"
    return conn.execute(f"SELECT count(*) AS n FROM normalized_event WHERE {cond}", (value,)).fetchone()["n"]


def _find_threat(conn, threat_id, lock=False):
    t = conn.execute(f"{_THREAT_SELECT} WHERE t.threat_id = %s" + (" FOR UPDATE OF t" if lock else ""),
                     (threat_id,)).fetchone()
    if t is None:
        raise ApiError.not_found("위협 이벤트")
    return t


# ───────────── 이벤트 흐름 분석 · 3줄 요약 (No 95–96) ─────────────

def summarize(conn, threat_id):
    """근거 이벤트 · 같은 IP/계정의 앞뒤 기록으로 흐름을 3줄 요약해 flow_summary 에 저장.

    1줄: 무엇이 언제부터 얼마나 / 2줄: 같은 출발지 · 계정의 이전 기록 / 3줄: 이후 결과와 권고.
    발생 원인(cause)이 비어 있으면 함께 채운다.
    """
    t = _find_threat(conn, threat_id, lock=True)
    events = conn.execute(
        """
        SELECT e.event_time, e.event_type_code, et.name AS type_name, e.user_account, e.host_name,
               host(e.source_ip) AS source_ip, e.dest_port, e.extra
          FROM threat_event_link l
          JOIN normalized_event e ON e.event_id = l.event_id AND e.event_time = l.event_time
          LEFT JOIN event_type et ON et.event_type_code = e.event_type_code
         WHERE l.threat_id = %s ORDER BY e.event_time
        """, (threat_id,)).fetchall()
    lines = [_line_what(t, events), _line_history(conn, t), _line_outcome(conn, t, events)]
    summary = "\n".join(lines)
    cause = t["cause"] or _cause(t, events)
    conn.execute("UPDATE threat_event SET flow_summary = %s, cause = %s, summary_generated_at = now() "
                 "WHERE threat_id = %s", (summary, cause[:500], threat_id))
    return threat_analysis(conn, threat_id)


def _hm(t):
    return t.astimezone(KST).strftime("%H:%M")


def _md(t):
    return t.astimezone(KST).strftime("%m-%d")


def _duration(a, b):
    sec = int((b - a).total_seconds())
    if sec < 60:
        return f"{max(sec, 1)}초"
    if sec < 3600:
        return f"약 {round(sec / 60)}분"
    return f"약 {sec / 3600:.1f}시간"


def _top(values, n=2):
    c = Counter(v for v in values if v)
    return " · ".join(k for k, _ in c.most_common(n))


def _line_what(t, events):
    if not events:
        return f"{_md(t['first_event_time'])} {_hm(t['first_event_time'])} '{t['rule_name']}' 규칙 조건 충족 (근거 로그 없음)"
    first, last = events[0]["event_time"], events[-1]["event_time"]
    kind = _top(e["type_name"] or e["event_type_code"] for e in events)
    who = []
    users = _top((e["user_account"] for e in events), 3)
    if users:
        who.append(f"{users} 계정")
    hosts = _top((e["host_name"] for e in events), 2)
    if hosts:
        who.append(f"{hosts} 서버")
    subject = (" ".join(who) + "에서 ") if who else ""
    if len(events) == 1:
        e = events[0]
        detail = ""
        extra = e["extra"] if isinstance(e["extra"], dict) else {}
        if extra.get("COMMAND"):
            detail = f" ({extra.get('USER', '?')} 권한으로 {extra['COMMAND']})"
        elif extra.get("detail"):
            detail = f" ({extra['detail'][:60]})"
        return f"{_md(first)} {_hm(first)} {subject}{kind} 발생{detail}"
    return f"{_md(first)} {_hm(first)}부터 {_duration(first, last)}간 {subject}{kind} {len(events)}건 집중 발생"


def _line_history(conn, t):
    if t["src"]:
        prev = conn.execute(
            """
            SELECT detected_at FROM threat_event WHERE source_ip = %s::inet AND threat_id <> %s AND detected_at < %s
             ORDER BY detected_at
            """, (t["src"], t["threat_id"], t["detected_at"])).fetchall()
        if prev:
            days = ", ".join(sorted({_md(p["detected_at"]) for p in prev}))
            return f"같은 IP {t['src']} 는 이전에도 {len(prev)}건 탐지된 이력이 있음 ({days})"
        seen = conn.execute(
            "SELECT min(event_time) AS f, count(*) AS n FROM normalized_event WHERE source_ip = %s::inet",
            (t["src"],)).fetchone()
        return f"출발지 {t['src']} 의 전체 기록 {seen['n']}건, 첫 기록 {_md(seen['f'])} {_hm(seen['f'])}" \
            if seen["f"] else f"출발지 {t['src']} 의 이전 기록 없음"
    if t["user_account"]:
        account = t["user_account"].split("@")[0]
        prev = conn.execute(
            "SELECT count(*) AS n FROM threat_event WHERE user_account = %s AND threat_id <> %s AND detected_at < %s",
            (t["user_account"], t["threat_id"], t["detected_at"])).fetchone()["n"]
        recent = conn.execute(
            """
            SELECT count(*) AS n FROM normalized_event
             WHERE user_account = %s AND event_time BETWEEN %s AND %s
            """, (account, t["first_event_time"] - timedelta(hours=1), t["first_event_time"])).fetchone()["n"]
        if prev:
            return f"{account} 계정은 이전에도 {prev}건 탐지됨 · 직전 1시간 활동 {recent}건"
        return f"{account} 계정의 직전 1시간 활동 {recent}건, 이전 탐지 이력 없음"
    after = conn.execute(
        """
        SELECT t2.threat_no, d.name FROM threat_event t2 LEFT JOIN detection_rule d ON d.rule_id = t2.rule_id
         WHERE t2.target_id = %s AND t2.threat_id <> %s AND t2.detected_at BETWEEN %s AND %s
         ORDER BY t2.detected_at LIMIT 1
        """, (t["target_id"], t["threat_id"], t["detected_at"] - timedelta(hours=1),
              t["detected_at"] + timedelta(hours=1))).fetchone()
    if after:
        return f"같은 서버에서 앞뒤 1시간 안에 '{after['name']}' 탐지({after['threat_no']})와 이어짐"
    return "같은 서버에서 앞뒤 1시간 안에 다른 탐지 없음"


def _line_outcome(conn, t, events):
    types = {e["event_type_code"] for e in events}
    if "ssh_auth_failed" in types and t["src"]:
        ok = conn.execute(
            """
            SELECT min(event_time) AS at, string_agg(DISTINCT user_account, ', ') AS users FROM normalized_event
             WHERE source_ip = %s::inet AND event_type_code = 'ssh_login_success' AND event_time >= %s
            """, (t["src"], t["first_event_time"])).fetchone()
        if ok["at"]:
            return f"{_hm(ok['at'])} 같은 IP의 로그인 성공({ok['users']}) 확인 — 계정 탈취 여부 즉시 점검 필요"
        return "성공한 로그인은 없으며 해당 IP 방화벽 차단 검토 필요"
    if "http_403" in types or "http_404" in types:
        return "관리자 경로 접근은 모두 거부됨 · 정찰 단계로 보고 출발지 차단 권고"
    if "sudo_exec" in types:
        return "root 권한 획득 후 실행한 명령과 계정 · 설정 변경 여부 확인 필요"
    if types & {"user_created", "user_deleted", "usermod"}:
        return "변경된 계정이 승인된 작업인지 확인하고, 아니면 계정 잠금 · 원복 필요"
    if types & {"auditd_stopped", "audit_rule_changed"}:
        return "감사 기능 무력화 시도 — 감사 서비스 재시작과 변경자 확인 필요"
    if "ssh_login_success" in types:
        return "운영 시간 외 접속의 업무 사유를 확인하고, 없으면 계정 점검 필요"
    alert = "경보 " + (t["alert_no"] or "미생성")
    return f"위험 등급 {t['severity']} · {alert} — 담당자 확인 필요"


def _cause(t, events):
    where = f" {t['target_name']}" if t["target_name"] else ""
    who = t["src"] or t["user_account"] or t["group_key"] or "-"
    return f"{who} 의{where} '{t['rule_name']}' 규칙 탐지 ({(t['evidence'] or {}).get('observed', len(events))})"


# ───────────── 위험 등급 재정의 (No 102–111) ─────────────

_OVERRIDE_SELECT = """
    SELECT o.*, t.threat_no, t.severity AS current_severity, d.name AS rule_name,
           ru.login_id AS requested_login, ru.display_name AS requested_name,
           pu.login_id AS processed_login, pu.display_name AS processed_name
      FROM severity_override o
      JOIN threat_event t ON t.threat_id = o.threat_id
      LEFT JOIN detection_rule d ON d.rule_id = t.rule_id
      LEFT JOIN admin_user ru ON ru.user_id = o.requested_by
      LEFT JOIN admin_user pu ON pu.user_id = o.processed_by
"""


def _override_item(o):
    return {
        "overrideId": o["override_id"],
        "threatId": o["threat_id"],
        "threatNo": o["threat_no"],
        "ruleName": o["rule_name"],
        "fromSeverity": o["from_severity"],
        "toSeverity": o["to_severity"],
        "currentSeverity": o["current_severity"],
        "reason": o["reason"],
        "status": o["status"],
        "requestedBy": o["requested_by"],
        "requestedByName": o["requested_name"] or o["requested_login"],
        "requestedAt": iso(o["requested_at"]),
        "processedBy": o["processed_by"],
        "processedByName": o["processed_name"] or o["processed_login"],
        "processedAt": iso(o["processed_at"]),
        "processComment": o["process_comment"],
    }


def list_overrides(conn, status=None, threat_id=None, page=0, size=50):
    """재정의 요청 목록 · 처리 상태 (No 107–108). 최신 요청순."""
    page, size = paging(page, size)
    clauses, args = [], []
    if status:
        if status not in OVERRIDE_STATUSES:
            raise ApiError.bad_request(f"알 수 없는 처리 상태입니다: {status}")
        clauses.append("o.status = %s")
        args.append(status)
    if threat_id is not None:
        clauses.append("o.threat_id = %s")
        args.append(threat_id)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    total = conn.execute(f"SELECT count(*) AS n FROM severity_override o{where}", args).fetchone()["n"]
    rows = conn.execute(f"{_OVERRIDE_SELECT}{where} ORDER BY o.requested_at DESC, o.override_id DESC "
                        "LIMIT %s OFFSET %s", [*args, size, page * size]).fetchall()
    return page_result([_override_item(r) for r in rows], total, page, size)


def request_override(conn, threat_id, to_severity, reason):
    """위험 등급 수정 요청 등록 · 변경 사유(필수) (No 104–105). 승인 대기(PENDING)로 저장."""
    _check_severity(to_severity)
    reason = blank_to_none(reason)
    if reason is None:
        raise ApiError.bad_request("변경 사유를 입력하세요.")
    if len(reason) > 1000:
        raise ApiError.bad_request("변경 사유는 1000자 이하로 입력하세요.")
    t = _find_threat(conn, threat_id, lock=True)
    if t["severity"] == to_severity:
        raise ApiError.bad_request("현재 등급과 같은 등급으로는 요청할 수 없습니다.")
    if conn.execute("SELECT 1 FROM severity_override WHERE threat_id = %s AND status = 'PENDING'",
                    (threat_id,)).fetchone():
        raise ApiError(409, "이 위협 이벤트에는 처리 대기 중인 요청이 이미 있습니다.")
    user = current_user()
    row = conn.execute(
        """
        INSERT INTO severity_override (threat_id, from_severity, to_severity, reason, requested_by)
        VALUES (%s, %s, %s, %s, %s) RETURNING override_id
        """, (threat_id, t["severity"], to_severity, reason, user["user_id"])).fetchone()
    audit(conn, MENU, AUDIT_CREATE, "severity_override", row["override_id"], None,
          {"threat_no": t["threat_no"], "from": t["severity"], "to": to_severity, "reason": reason},
          f"위험 등급 재정의 요청: {t['threat_no']} {t['severity']} → {to_severity}")
    return _get_override(conn, row["override_id"])


def process_override(conn, override_id, approve, comment):
    """요청 승인 · 반려 (No 110), 변경 전후 등급 · 처리자 · 처리 시각 저장 (No 111).

    승인: threat_event · alert · 근거 normalized_event 의 등급을 변경. 반려: 요청 상태만 변경.
    본인이 요청한 건은 본인이 처리할 수 없다 (명세서 CHECK processed_by <> requested_by).
    """
    comment = blank_to_none(comment)
    if comment and len(comment) > 500:
        raise ApiError.bad_request("처리 의견은 500자 이하로 입력하세요.")
    o = conn.execute("SELECT * FROM severity_override WHERE override_id = %s FOR UPDATE", (override_id,)).fetchone()
    if o is None:
        raise ApiError.not_found("재정의 요청")
    if o["status"] != "PENDING":
        raise ApiError(409, "이미 처리된 요청입니다.")
    user = current_user()
    if o["requested_by"] == user["user_id"]:
        raise ApiError.forbidden("본인이 요청한 건은 본인이 승인하거나 반려할 수 없습니다.")
    t = _find_threat(conn, o["threat_id"], lock=True)
    status = "APPROVED" if approve else "REJECTED"
    conn.execute(
        """
        UPDATE severity_override SET status = %s, processed_by = %s, processed_at = now(), process_comment = %s
         WHERE override_id = %s
        """, (status, user["user_id"], comment, override_id))
    if approve:
        to = o["to_severity"]
        conn.execute("UPDATE threat_event SET severity = %s WHERE threat_id = %s", (to, t["threat_id"]))
        conn.execute("UPDATE alert SET severity = %s, updated_at = now() WHERE threat_id = %s", (to, t["threat_id"]))
        conn.execute(
            """
            UPDATE normalized_event e SET severity = %s
              FROM threat_event_link l
             WHERE l.threat_id = %s AND e.event_id = l.event_id AND e.event_time = l.event_time
            """, (to, t["threat_id"]))
        # 대시보드 · 보고서 집계(등급별 건수)에 바뀐 등급 반영
        stats.aggregate_range(conn, t["first_event_time"], t["last_event_time"])
    audit(conn, MENU, AUDIT_APPROVE if approve else AUDIT_REJECT, "severity_override", override_id,
          {"status": "PENDING", "severity": t["severity"]},
          {"status": status, "severity": o["to_severity"] if approve else t["severity"], "comment": comment},
          f"위험 등급 재정의 {'승인' if approve else '반려'}: {t['threat_no']} "
          f"{o['from_severity']} → {o['to_severity']}")
    return _get_override(conn, override_id)


def _get_override(conn, override_id):
    return _override_item(conn.execute(f"{_OVERRIDE_SELECT} WHERE o.override_id = %s", (override_id,)).fetchone())


def _check_severity(severity):
    if severity not in SEVERITIES:
        raise ApiError.bad_request(f"알 수 없는 위험 등급입니다: {severity}")
