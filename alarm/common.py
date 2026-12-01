"""공통: 오류, 위험 등급, 시간대, 기간 · 페이지, 설정값, 현재 사용자, 관리자 작업 이력."""
from datetime import date, datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

from flask import current_app, g, has_app_context, has_request_context, request

from . import db

KST = ZoneInfo("Asia/Seoul")

# 위험 등급. 높은 순서 (화면 선택 목록 순서와 같다)
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # INFO=0 … CRITICAL=4


def max_severity(a, b):
    if a is None:
        return b
    if b is None:
        return a
    return a if _RANK[a] >= _RANK[b] else b


class ApiError(Exception):
    """API 오류. 응답은 {"message": "..."} 형식 (화면은 message 를 그대로 표시)."""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message

    @classmethod
    def not_found(cls, what):
        return cls(404, f"{what}을(를) 찾을 수 없습니다.")

    @classmethod
    def bad_request(cls, message):
        return cls(400, message)

    @classmethod
    def forbidden(cls, message="이 작업을 할 권한이 없습니다."):
        return cls(403, message)


def now_utc():
    return datetime.now(timezone.utc)


def blank_to_none(s):
    if s is None:
        return None
    s = str(s).strip()
    return s or None


def truncate(s, n):
    return s if s is None or len(s) <= n else s[:n]


def parse_date(s, label):
    """'YYYY-MM-DD' → date. 비어 있으면 None, 형식 오류는 ApiError(400)."""
    if not s:
        return None
    try:
        return date.fromisoformat(s)
    except ValueError:
        raise ApiError.bad_request(f"{label} 형식은 YYYY-MM-DD 입니다.") from None


def kst_day_start(d):
    """KST 날짜 d 의 00:00 (TIMESTAMPTZ 비교용)."""
    return datetime.combine(d, time.min, KST)


def date_clauses(column, start, end, clauses, args):
    """기간 조건(KST 날짜, 종료일 당일 포함)을 WHERE 절 목록에 더한다."""
    if start:
        clauses.append(f"{column} >= %s")
        args.append(kst_day_start(start))
    if end:
        clauses.append(f"{column} < %s")
        args.append(kst_day_start(end + timedelta(days=1)))


def paging(page, size, max_size=200):
    page = max(page or 0, 0)
    size = min(max(size or 50, 1), max_size)
    return page, size


def page_result(rows, total, page, size):
    return {"content": rows, "totalElements": total, "page": page, "size": size}


def reference_now():
    """화면 기준 '현재' 시각. REFERENCE_TIME 을 지정하면 그 시각(더미 데이터 시험용), 아니면 실제 현재 시각."""
    if has_app_context():
        ref = current_app.config.get("REFERENCE_TIME")
        if ref:
            return ref
    return now_utc()


# ───────────── 시스템 설정값 (TB_25) ─────────────

def get_setting(conn, key, default=None):
    row = conn.execute("SELECT setting_value FROM system_setting WHERE setting_key = %s", (key,)).fetchone()
    return default if row is None or row["setting_value"] is None else row["setting_value"]


# ───────────── 현재 사용자 ─────────────
# 로그인 세션(auth.py)이 요청마다 g.user 에 admin_user 행을 넣는다. 요청 밖(백그라운드 작업)이면 None.

def current_user():
    return getattr(g, "user", None) if has_request_context() else None


def current_user_id():
    user = current_user()
    return None if user is None else user["user_id"]


def client_ip():
    """요청 IP (admin_audit_log.client_ip). 요청 밖(탐지 스레드)에서는 None."""
    return request.remote_addr if has_request_context() else None


# ───────────── 관리자 작업 이력 (TB_04, INSERT 전용) ─────────────
AUDIT_CREATE = "CREATE"
AUDIT_UPDATE = "UPDATE"
AUDIT_DELETE = "DELETE"
AUDIT_APPROVE = "APPROVE"
AUDIT_REJECT = "REJECT"
AUDIT_LOCK = "LOCK"
AUDIT_PASSWORD_CHANGE = "PASSWORD_CHANGE"


def audit(conn, menu, action, target_table, target_id, before, after, summary, user_id=None):
    """호출한 쪽 트랜잭션 안에서 기록된다. 업무 변경이 롤백되면 이력도 함께 롤백.

    user_id 를 주지 않으면 현재 로그인 사용자(요청 밖이면 NULL = 시스템 작업).
    """
    conn.execute(
        """
        INSERT INTO admin_audit_log (user_id, menu, action, target_table, target_id,
                                     before_value, after_value, summary, client_ip)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::inet)
        """,
        (user_id if user_id is not None else current_user_id(), menu, action, target_table,
         None if target_id is None else str(target_id),
         db.jsonb(_json_safe(before)), db.jsonb(_json_safe(after)),
         truncate(summary, 500), client_ip()),
    )


def _json_safe(value):
    """datetime 등을 JSONB 에 넣을 수 있는 값으로 바꾼다."""
    if isinstance(value, dict):
        return {k: _json_safe(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_json_safe(v) for v in value]
    if isinstance(value, datetime):
        return iso(value)
    return value


def iso(t):
    """UTC ISO-8601 문자열 (예: 2026-11-10T07:41:43.123Z)."""
    if t is None:
        return None
    return t.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
