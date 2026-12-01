"""시스템 설정 (WBS 3.9 · No 213–238).

기능-테이블 매핑
  화면 설정 (214–218)          C · R · U user_preference (dashboard.py)
  로그 보관 · 저장 현황 (219–223) C admin_audit_log / R · U system_setting / D 파티션 DROP (maintenance.py)
  경보 설정 (224–228)           C admin_audit_log / R · U alert_policy · system_setting
  시스템 정보 (229–233)         R service_status
  관리자 이력 (234–238)         R admin_audit_log · login_history
"""
import re
from datetime import timedelta

from . import db, maintenance
from .common import (
    AUDIT_UPDATE, SEVERITIES, ApiError, audit, current_user_id, date_clauses, iso, now_utc, page_result, paging,
)

MENU = "시스템 설정"
APP_VERSION = "0.2.0"
HEARTBEAT_TIMEOUT_SEC = 60  # 이 시간 넘게 갱신이 없으면 화면에서 DOWN (명세서 TB_26)
ALERT_MODES = ("IMMEDIATE", "THRESHOLD", "NONE")


# ───────────── 설정값 (system_setting) ─────────────

def _int_range(lo, hi):
    def check(v):
        if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
            raise ApiError.bad_request(f"{lo}–{hi} 사이의 정수를 입력하세요.")
        return v
    return check


def _hhmm(v):
    if not isinstance(v, str) or not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", v):
        raise ApiError.bad_request("시각은 HH:MM 형식(예: 03:00)으로 입력하세요.")
    return v


# 화면에서 바꿀 수 있는 키와 검증 (그 외 키는 읽기 전용)
EDITABLE = {
    "log.retention_days": _int_range(1, 3650),
    "log.purge_time": _hhmm,
    "auth.session_idle_min": _int_range(5, 480),
    "auth.lock_fail_count": _int_range(3, 20),
    "auth.lock_minutes": _int_range(1, 1440),
    "auth.password_min_length": _int_range(8, 64),
    "detect.default_window_sec": _int_range(10, 86400),
    "detect.default_threshold": _int_range(1, 100000),
}


def list_settings(conn):
    rows = conn.execute(
        """
        SELECT s.*, u.login_id FROM system_setting s LEFT JOIN admin_user u ON u.user_id = s.updated_by
         ORDER BY s.setting_key
        """).fetchall()
    return [{"key": r["setting_key"], "value": r["setting_value"], "description": r["description"],
             "editable": r["setting_key"] in EDITABLE, "updatedBy": r["login_id"], "updatedAt": iso(r["updated_at"])}
            for r in rows]


def update_settings(conn, values):
    """여러 설정값을 한 번에 저장 (바뀐 값만 관리자 이력에 기록). values: {key: value}"""
    if not isinstance(values, dict) or not values:
        raise ApiError.bad_request("변경할 설정값을 입력하세요.")
    for key in values:
        if key not in EDITABLE:
            raise ApiError.bad_request(f"바꿀 수 없는 설정입니다: {key}")
    current = {r["setting_key"]: r["setting_value"] for r in conn.execute(
        "SELECT setting_key, setting_value FROM system_setting WHERE setting_key = ANY(%s) FOR UPDATE",
        (list(values),)).fetchall()}
    for key, raw in values.items():
        try:
            value = EDITABLE[key](raw)
        except ApiError as e:
            raise ApiError.bad_request(f"{key}: {e.message}") from None
        if current.get(key) == value:
            continue
        conn.execute(
            """
            INSERT INTO system_setting (setting_key, setting_value, updated_by, updated_at) VALUES (%s, %s, %s, now())
            ON CONFLICT (setting_key) DO UPDATE SET setting_value = EXCLUDED.setting_value,
                   updated_by = EXCLUDED.updated_by, updated_at = now()
            """, (key, db.jsonb(value), current_user_id()))
        audit(conn, MENU, AUDIT_UPDATE, "system_setting", key, {"value": current.get(key)}, {"value": value},
              f"설정 변경: {key} {current.get(key)} → {value}")
    return list_settings(conn)


# ───────────── 로그 저장 현황 (No 222–223) ─────────────

def storage(conn, quota_gb):
    parts = maintenance.partitions(conn)
    by_table = {}
    for p in parts:
        t = by_table.setdefault(p["table"], {"table": p["table"], "bytes": 0, "partitions": 0})
        t["bytes"] += p["bytes"]
        t["partitions"] += 1
    db_bytes = conn.execute("SELECT pg_database_size(current_database()) AS b").fetchone()["b"]
    quota = int(quota_gb * 1024 ** 3)
    retention = conn.execute("SELECT setting_value AS v FROM system_setting WHERE setting_key = 'log.retention_days'"
                             ).fetchone()
    cutoff = now_utc() - timedelta(days=int(retention["v"]) if retention else 90)
    return {
        "databaseBytes": db_bytes,
        "quotaBytes": quota,
        "remainingBytes": max(quota - db_bytes, 0),
        "usedRatio": round(db_bytes / quota, 4) if quota else None,
        "tables": list(by_table.values()),
        "partitions": [{**p, "from": iso(p["from"]), "to": iso(p["to"]),
                        "expired": p["to"] is not None and p["to"] <= cutoff} for p in parts],
    }


# ───────────── 경보 설정 (No 224–228) ─────────────

def alert_policies(conn):
    rows = {r["severity"]: r for r in conn.execute(
        "SELECT p.*, u.login_id FROM alert_policy p LEFT JOIN admin_user u ON u.user_id = p.updated_by").fetchall()}
    return [{"severity": s, "alertMode": rows[s]["alert_mode"], "thresholdCount": rows[s]["threshold_count"],
             "thresholdWindowSec": rows[s]["threshold_window_sec"], "updatedBy": rows[s]["login_id"],
             "updatedAt": iso(rows[s]["updated_at"])} for s in SEVERITIES if s in rows]


def update_alert_policy(conn, severity, req):
    """위험 등급별 경보 발생 조건 (No 226): 즉시 / 누적(기간 · 횟수) / 생성 안 함."""
    if severity not in SEVERITIES:
        raise ApiError.not_found("경보 정책")
    if not isinstance(req, dict):
        raise ApiError.bad_request("입력값을 확인하세요.")
    mode = req.get("alertMode")
    if mode not in ALERT_MODES:
        raise ApiError.bad_request("경보 조건은 IMMEDIATE, THRESHOLD, NONE 중 하나입니다.")
    count = window = None
    if mode == "THRESHOLD":
        count, window = req.get("thresholdCount"), req.get("thresholdWindowSec")
        for v, label in ((count, "누적 횟수"), (window, "누적 기간(초)")):
            if not isinstance(v, int) or isinstance(v, bool) or v <= 0:
                raise ApiError.bad_request(f"{label}는 1 이상의 정수입니다.")
    before = conn.execute("SELECT * FROM alert_policy WHERE severity = %s FOR UPDATE", (severity,)).fetchone()
    conn.execute(
        """
        INSERT INTO alert_policy (severity, alert_mode, threshold_count, threshold_window_sec, updated_by, updated_at)
        VALUES (%s, %s, %s, %s, %s, now())
        ON CONFLICT (severity) DO UPDATE SET alert_mode = EXCLUDED.alert_mode,
               threshold_count = EXCLUDED.threshold_count, threshold_window_sec = EXCLUDED.threshold_window_sec,
               updated_by = EXCLUDED.updated_by, updated_at = now()
        """, (severity, mode, count, window, current_user_id()))
    b = None if before is None else {"alert_mode": before["alert_mode"], "threshold_count": before["threshold_count"],
                                     "threshold_window_sec": before["threshold_window_sec"]}
    audit(conn, MENU, AUDIT_UPDATE, "alert_policy", severity, b,
          {"alert_mode": mode, "threshold_count": count, "threshold_window_sec": window},
          f"경보 정책 변경: {severity} {b['alert_mode'] if b else '-'} → {mode}")
    return alert_policies(conn)


# ───────────── 시스템 정보 (No 229–233) ─────────────

def system_info(conn):
    now = now_utc()
    services = []
    for r in conn.execute("SELECT * FROM service_status ORDER BY service_code").fetchall():
        stale = (now - r["last_heartbeat_at"]).total_seconds() > HEARTBEAT_TIMEOUT_SEC
        services.append({"serviceCode": r["service_code"], "name": r["name"],
                         "status": "DOWN" if stale else r["status"], "reportedStatus": r["status"],
                         "stale": stale, "version": r["version"], "message": r["message"],
                         "lastHeartbeatAt": iso(r["last_heartbeat_at"])})
    db_version = conn.execute("SHOW server_version").fetchone()["server_version"]
    return {"version": APP_VERSION, "databaseVersion": f"PostgreSQL {db_version}", "checkedAt": iso(now),
            "heartbeatTimeoutSec": HEARTBEAT_TIMEOUT_SEC, "services": services}


def db_heartbeat(conn):
    version = conn.execute("SHOW server_version").fetchone()["server_version"]
    conn.execute(
        """
        INSERT INTO service_status (service_code, name, status, version, message, last_heartbeat_at)
        VALUES ('DB', '데이터베이스', 'UP', %s, %s, now())
        ON CONFLICT (service_code) DO UPDATE SET status = 'UP', version = EXCLUDED.version,
               message = EXCLUDED.message, last_heartbeat_at = now()
        """, (APP_VERSION, f"PostgreSQL {version} 정상"))


# ───────────── 관리자 이력 (No 234–238) ─────────────

def audit_logs(conn, start=None, end=None, menu=None, action=None, user_id=None, page=0, size=50):
    """관리자 설정 변경 이력: 변경 내용 · 작업자 · 일시 (No 236)."""
    page, size = paging(page, size)
    clauses, args = [], []
    date_clauses("a.created_at", start, end, clauses, args)
    for col, v in (("a.menu", menu), ("a.action", action), ("a.user_id", user_id)):
        if v not in (None, ""):
            clauses.append(f"{col} = %s")
            args.append(v)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    total = conn.execute(f"SELECT count(*) AS n FROM admin_audit_log a{where}", args).fetchone()["n"]
    rows = conn.execute(
        f"""
        SELECT a.*, host(a.client_ip) AS ip, u.login_id, u.display_name
          FROM admin_audit_log a LEFT JOIN admin_user u ON u.user_id = a.user_id{where}
         ORDER BY a.created_at DESC, a.audit_id DESC LIMIT %s OFFSET %s
        """, [*args, size, page * size]).fetchall()
    return page_result([{
        "auditId": r["audit_id"], "createdAt": iso(r["created_at"]), "userId": r["user_id"],
        "loginId": r["login_id"], "displayName": r["display_name"], "menu": r["menu"], "action": r["action"],
        "targetTable": r["target_table"], "targetId": r["target_id"], "summary": r["summary"],
        "beforeValue": r["before_value"], "afterValue": r["after_value"], "clientIp": r["ip"],
    } for r in rows], total, page, size)


def audit_menus(conn):
    return [r["menu"] for r in conn.execute("SELECT DISTINCT menu FROM admin_audit_log ORDER BY menu").fetchall()]


def login_history(conn, start=None, end=None, result=None, login_id=None, page=0, size=50):
    """로그인 성공 · 실패 이력: 성공/실패 여부 · 계정 · 접속 IP · 일시 (No 238). 실패 사유는 내부용이라 내보내지 않는다."""
    page, size = paging(page, size)
    clauses, args = [], []
    date_clauses("h.created_at", start, end, clauses, args)
    if result:
        if result not in ("SUCCESS", "FAIL", "LOCKED", "LOGOUT", "EXPIRED"):
            raise ApiError.bad_request(f"알 수 없는 결과입니다: {result}")
        clauses.append("h.result = %s")
        args.append(result)
    if login_id:
        clauses.append("h.input_login_id = %s")
        args.append(login_id)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    total = conn.execute(f"SELECT count(*) AS n FROM login_history h{where}", args).fetchone()["n"]
    rows = conn.execute(
        f"""
        SELECT h.history_id, h.user_id, h.input_login_id, host(h.client_ip) AS ip, h.result, h.created_at,
               u.display_name
          FROM login_history h LEFT JOIN admin_user u ON u.user_id = h.user_id{where}
         ORDER BY h.created_at DESC, h.history_id DESC LIMIT %s OFFSET %s
        """, [*args, size, page * size]).fetchall()
    return page_result([{
        "historyId": r["history_id"], "createdAt": iso(r["created_at"]), "userId": r["user_id"],
        "loginId": r["input_login_id"], "displayName": r["display_name"], "clientIp": r["ip"],
        "result": r["result"], "registered": r["user_id"] is not None,
    } for r in rows], total, page, size)
