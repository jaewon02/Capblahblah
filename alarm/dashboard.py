"""통합 대시보드 (WBS 3.10 · No 153–186) · 사용자 화면 설정 (No 182–186, 214–218).

기능-테이블 매핑
  현황 · 추이 · 분포 · TOP5 (153–181)  R stat_event_hourly · alert · threat_event · collect_job(raw_log)
  대시보드 설정 (182–186)              C · R · U user_preference

조회 기간(1H · 24H · 7D)은 '현재'(REFERENCE_TIME 또는 실제 현재 시각)부터 거슬러 계산한다.
"""
from datetime import timedelta

from . import db, stats
from .common import KST, SEVERITIES, ApiError, current_user_id, iso, reference_now

PERIODS = {"1H": timedelta(hours=1), "24H": timedelta(hours=24), "7D": timedelta(days=7)}
WIDGETS = ("collect_stats", "event_stats", "trend", "severity_ratio", "attack_type_top5", "attack_ip_top5",
           "recent_threats", "alerts")
LIST_COLUMNS = ("source_ip", "user_account", "raw_preview")
THEMES = ("LIGHT", "DARK")


# ───────────── 사용자 화면 설정 (user_preference) ─────────────

def _default_pref():
    return {"theme": "DARK", "dashboardPeriod": "24H", "dashboardWidgets": {w: True for w in WIDGETS},
            "listColumns": {c: True for c in LIST_COLUMNS}}


def get_pref(conn, user_id):
    r = conn.execute("SELECT * FROM user_preference WHERE user_id = %s", (user_id,)).fetchone()
    pref = _default_pref()
    if r:
        pref.update(theme=r["theme"], dashboardPeriod=r["dashboard_period"], updatedAt=iso(r["updated_at"]))
        pref["dashboardWidgets"].update({k: bool(v) for k, v in (r["dashboard_widgets"] or {}).items() if k in WIDGETS})
        pref["listColumns"].update({k: bool(v) for k, v in (r["list_columns"] or {}).items() if k in LIST_COLUMNS})
    return pref


def save_pref(conn, user_id, req):
    """테마 · 조회 기간 · 위젯 표시 · 목록 표시 항목 저장 (바꾸지 않은 항목은 그대로)."""
    if not isinstance(req, dict):
        raise ApiError.bad_request("입력값을 확인하세요.")
    pref = get_pref(conn, user_id)
    theme = req.get("theme", pref["theme"])
    if theme not in THEMES:
        raise ApiError.bad_request("테마는 LIGHT 또는 DARK 입니다.")
    period = req.get("dashboardPeriod", pref["dashboardPeriod"])
    if period not in PERIODS:
        raise ApiError.bad_request("조회 기간은 1H, 24H, 7D 중 하나입니다.")
    widgets = {**pref["dashboardWidgets"], **_flags(req.get("dashboardWidgets"), WIDGETS, "위젯")}
    columns = {**pref["listColumns"], **_flags(req.get("listColumns"), LIST_COLUMNS, "표시 항목")}
    conn.execute(
        """
        INSERT INTO user_preference (user_id, theme, dashboard_period, dashboard_widgets, list_columns, updated_at)
        VALUES (%s, %s, %s, %s, %s, now())
        ON CONFLICT (user_id) DO UPDATE
           SET theme = EXCLUDED.theme, dashboard_period = EXCLUDED.dashboard_period,
               dashboard_widgets = EXCLUDED.dashboard_widgets, list_columns = EXCLUDED.list_columns,
               updated_at = now()
        """, (user_id, theme, period, db.jsonb(widgets), db.jsonb(columns)))
    return get_pref(conn, user_id)


def _flags(value, allowed, label):
    if value is None:
        return {}
    if not isinstance(value, dict) or not all(isinstance(v, bool) for v in value.values()):
        raise ApiError.bad_request(f"{label} 설정 형식을 확인하세요.")
    unknown = set(value) - set(allowed)
    if unknown:
        raise ApiError.bad_request(f"알 수 없는 {label}입니다: {', '.join(sorted(unknown))}")
    return value


# ───────────── 대시보드 ─────────────

def dashboard(conn, period=None):
    if period is None:
        period = get_pref(conn, current_user_id())["dashboardPeriod"] if current_user_id() else "24H"
    if period not in PERIODS:
        raise ApiError.bad_request("조회 기간은 1H, 24H, 7D 중 하나입니다.")
    end = reference_now()
    start = end - PERIODS[period]
    return {
        "period": period,
        "from": iso(start),
        "to": iso(end),
        "collect": _collect(conn, start, end),
        "events": _events(conn, start, end),
        "hourlyTrend": _trend(conn, end, hours=True, span=period),
        "dailyTrend": _trend(conn, end, hours=False),
        "attackTypeTop5": _attack_types(conn, start, end),
        "attackIpTop5": _attack_ips(conn, start, end),
        "recentThreats": _recent_threats(conn, start, end),
        "alerts": _alerts(conn, start, end),
    }


def _collect(conn, start, end):
    """전체 로그 수집 건수 · 수집 대상별 로그 건수 (No 156–157)."""
    rows = conn.execute(
        """
        SELECT t.target_id, t.name, count(*) AS cnt
          FROM raw_log r JOIN collect_target t ON t.target_id = r.target_id
         WHERE r.received_at >= %s AND r.received_at < %s
         GROUP BY t.target_id, t.name ORDER BY cnt DESC
        """, (start, end)).fetchall()
    return {"total": sum(r["cnt"] for r in rows),
            "byTarget": [{"targetId": r["target_id"], "name": r["name"], "count": r["cnt"]} for r in rows]}


def _events(conn, start, end):
    """전체 이벤트 발생 건수 · 위험 등급별 건수 (No 160–161) · 등급 비율 (No 169)."""
    by_sev = stats.counts(conn, start, end, [("sev", "s.severity", "coalesce(e.severity, 'NONE')")])
    total = sum(by_sev.values())
    return {
        "total": total,
        "bySeverity": [{"severity": s, "count": by_sev.get((s,), 0)} for s in SEVERITIES],
        "unrated": by_sev.get(("NONE",), 0),
    }


def _trend(conn, end, hours, span="24H"):
    """시간대별 · 일자별 이벤트 그래프 (No 163–166). 시각은 KST.

    시간대별은 조회 기간을 따른다(No 184): 1H · 24H = 최근 24시간, 7D = 최근 168시간.
    1시간을 1시간 단위로 그리면 막대 1–2개뿐이라 1H 도 24시간으로 보여 준다. 일자별은 항상 최근 7일.
    """
    if hours:
        count = 168 if span == "7D" else 24
        last = stats.floor_hour(end)
        start = last - timedelta(hours=count - 1)
        buckets = [start + timedelta(hours=i) for i in range(count)]
        counts = stats.counts(conn, start, end, [
            ("b", "s.bucket_hour", "date_trunc('hour', e.event_time)"),
            ("rated", "(s.severity <> 'NONE')", "(e.severity IS NOT NULL)")])
        label = (lambda b: b.astimezone(KST).strftime("%m-%d %H시")) if count > 24 else             (lambda b: b.astimezone(KST).strftime("%H시"))  # noqa: E731
        key = lambda b: b  # noqa: E731
    else:
        today = end.astimezone(KST).replace(hour=0, minute=0, second=0, microsecond=0)
        start = today - timedelta(days=6)
        buckets = [start + timedelta(days=i) for i in range(7)]
        counts = stats.counts(conn, start, end, [
            ("b", "date_trunc('day', s.bucket_hour AT TIME ZONE 'Asia/Seoul')",
             "date_trunc('day', e.event_time AT TIME ZONE 'Asia/Seoul')"),
            ("rated", "(s.severity <> 'NONE')", "(e.severity IS NOT NULL)")])
        label = lambda b: b.strftime("%m-%d")  # noqa: E731
        key = lambda b: b.replace(tzinfo=None)  # noqa: E731 — AT TIME ZONE 결과는 시간대 없는 KST 시각
    series = []
    for b in buckets:
        total = counts.get((key(b), False), 0) + counts.get((key(b), True), 0)
        series.append({"bucket": iso(b), "label": label(b), "count": total, "rated": counts.get((key(b), True), 0)})
    return series


def _attack_types(conn, start, end):
    """공격 유형 TOP 5 (No 171): event_type.attack_type 이 있는 이벤트를 발생 건수 기준으로."""
    counts = stats.counts(conn, start, end, [("attack", "et.attack_type", "et.attack_type")],
                          (" AND et.attack_type IS NOT NULL", " AND et.attack_type IS NOT NULL", ()))
    top = sorted(counts.items(), key=lambda kv: -kv[1])[:5]
    return [{"attackType": k[0], "count": v} for k, v in top]


def _attack_ips(conn, start, end):
    """주요 공격 IP TOP 5 (No 174): 공격 유형 이벤트의 출발지 IP 를 발생 건수 기준으로."""
    rows = conn.execute(
        """
        SELECT host(e.source_ip) AS ip, count(*) AS cnt, max(e.event_time) AS last_seen,
               string_agg(DISTINCT et.attack_type, ', ') AS attacks
          FROM normalized_event e JOIN event_type et ON et.event_type_code = e.event_type_code
         WHERE e.event_time >= %s AND e.event_time < %s AND et.attack_type IS NOT NULL AND e.source_ip IS NOT NULL
         GROUP BY e.source_ip ORDER BY cnt DESC LIMIT 5
        """, (start, end)).fetchall()
    return [{"ip": r["ip"], "count": r["cnt"], "lastSeen": iso(r["last_seen"]), "attackTypes": r["attacks"]}
            for r in rows]


def _recent_threats(conn, start, end, limit=8):
    """최근 위협 이벤트 목록 (No 176): 조회 기간 안, 최신순, 클릭 시 상세로 이동."""
    rows = conn.execute(
        """
        SELECT t.threat_id, t.threat_no, t.detected_at, t.severity, t.group_key, r.name AS rule_name
          FROM threat_event t LEFT JOIN detection_rule r ON r.rule_id = t.rule_id
         WHERE t.detected_at > %s AND t.detected_at <= %s ORDER BY t.detected_at DESC LIMIT %s
        """, (start, end, limit)).fetchall()
    return [{"threatId": r["threat_id"], "threatNo": r["threat_no"], "detectedAt": iso(r["detected_at"]),
             "severity": r["severity"], "groupKey": r["group_key"], "ruleName": r["rule_name"]} for r in rows]


def _alerts(conn, start, end, limit=8):
    """실시간 경보(조회 기간의 최근 발생 경보) · 미처리 경보(미확인 건수 — 기간과 무관한 현재 처리 대기 건수) (No 178–181)."""
    rows = conn.execute(
        "SELECT alert_id, alert_no, created_at, severity, title, status, is_false_positive FROM alert "
        "WHERE created_at > %s AND created_at <= %s ORDER BY created_at DESC, alert_id DESC LIMIT %s",
        (start, end, limit)).fetchall()
    unacked = conn.execute("SELECT count(*) AS n FROM alert WHERE status = 'NEW' AND NOT is_false_positive"
                           ).fetchone()["n"]
    return {
        "unackedCount": unacked,
        "recent": [{"alertId": r["alert_id"], "alertNo": r["alert_no"], "createdAt": iso(r["created_at"]),
                    "severity": r["severity"], "title": r["title"], "status": r["status"],
                    "falsePositive": r["is_false_positive"]} for r in rows],
    }
