"""로그인 및 인증 관리 (WBS 3.2 · No 1–24).

기능-테이블 매핑
  로그인 · 실패 관리 (2–8)   C login_history · admin_session · admin_audit_log / R admin_user
                             U admin_user(failed_login_count, locked_until, last_login_at)
  로그아웃 · 세션 (9–16)      C login_history / R · U admin_session(last_activity_at, revoked_at)
  비밀번호 변경 (17–24)       C admin_audit_log / R admin_user · system_setting / U admin_user(password_hash, …)

- 비밀번호는 bcrypt 해시(솔트 포함)만 저장. 평문 · 단독 SHA-256 금지 (No 23–24)
- 세션 토큰은 쿠키로만 주고, DB 에는 SHA-256 해시만 저장 (명세서 TB_02)
- 로그인 실패 사유는 login_history.fail_reason 에만 남기고 화면에는 같은 문구만 보인다 (No 4)
"""
import hashlib
import re
import secrets
from datetime import timedelta

import bcrypt

from .common import (
    AUDIT_LOCK, AUDIT_PASSWORD_CHANGE, ApiError, audit, get_setting, iso, now_utc, truncate,
)

MENU = "인증 관리"
ROLES = ("ADMIN", "ANALYST", "VIEWER")
ROLE_LABELS = {"ADMIN": "관리자", "ANALYST": "분석가", "VIEWER": "조회 전용"}

# 로그인 실패 시 화면 문구 — 없는 계정 · 비밀번호 오류 · 잠김 · 비활성 모두 같다 (No 4)
LOGIN_FAILED = "아이디 또는 비밀번호가 올바르지 않거나 로그인할 수 없는 상태입니다. 잠시 후 다시 시도하세요."

BCRYPT_ROUNDS = 12
_SPECIAL = re.compile(r"[^A-Za-z0-9]")


# ───────────── 비밀번호 해시 (No 5, 23–24) ─────────────

def hash_password(password):
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(BCRYPT_ROUNDS)).decode("ascii")


def verify_password(password, password_hash):
    """bcrypt 해시 비교. 해시 형식이 다르면(다른 방식으로 저장된 계정) 불일치."""
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("ascii"))
    except (ValueError, TypeError):
        return False


def check_complexity(conn, password):
    """비밀번호 정책 (No 19): 최소 길이(auth.password_min_length) + 영문 · 숫자 · 특수문자 조합."""
    min_len = int(get_setting(conn, "auth.password_min_length", 10))
    problems = []
    if len(password) < min_len:
        problems.append(f"{min_len}자 이상")
    if not re.search(r"[A-Za-z]", password):
        problems.append("영문 포함")
    if not re.search(r"\d", password):
        problems.append("숫자 포함")
    if not _SPECIAL.search(password):
        problems.append("특수문자 포함")
    if len(password) > 72:  # bcrypt 는 72바이트까지만 비교한다
        problems.append("72자 이하")
    if problems:
        raise ApiError.bad_request("비밀번호 조건을 확인하세요: " + ", ".join(problems))


def _token_hash(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


# ───────────── 로그인 (No 2–8) ─────────────

def login(conn, login_id, password, client_ip, user_agent):
    """성공 시 (세션 토큰 원문, 사용자 행, 만료 일시), 실패 시 None.

    실패도 login_history · 실패 횟수를 저장해야 하므로 예외를 던지지 않는다(롤백 방지).
    호출한 쪽이 커밋한 뒤 ApiError(401, LOGIN_FAILED) 로 응답한다.
    """
    login_id = (login_id or "").strip()
    if not login_id or not password:
        raise ApiError(400, "아이디와 비밀번호를 입력하세요.")
    login_id = truncate(login_id, 50)
    now = now_utc()
    user = conn.execute("SELECT * FROM admin_user WHERE login_id = %s FOR UPDATE", (login_id,)).fetchone()

    if user is None:
        _history(conn, None, login_id, client_ip, "FAIL", "NO_USER")
        return None
    if not user["is_active"]:
        _history(conn, user["user_id"], login_id, client_ip, "FAIL", "INACTIVE")
        return None

    # 제한 시간이 지났으면 자동 해제 (No 8)
    if user["locked_until"] is not None and user["locked_until"] <= now:
        conn.execute("UPDATE admin_user SET locked_until = NULL, failed_login_count = 0, updated_at = now() "
                     "WHERE user_id = %s", (user["user_id"],))
        user = {**user, "locked_until": None, "failed_login_count": 0}
    if user["locked_until"] is not None:
        _history(conn, user["user_id"], login_id, client_ip, "LOCKED", "LOCKED")
        return None

    if not verify_password(password, user["password_hash"]):
        _login_failed(conn, user, client_ip, now)
        return None

    # 성공: 실패 횟수 초기화 (No 7) · 세션 발급 (No 14)
    conn.execute("UPDATE admin_user SET failed_login_count = 0, locked_until = NULL, last_login_at = now(), "
                 "updated_at = now() WHERE user_id = %s", (user["user_id"],))
    token = secrets.token_urlsafe(32)
    expires_at = now + timedelta(minutes=_idle_minutes(conn))
    conn.execute(
        """
        INSERT INTO admin_session (token_hash, user_id, client_ip, user_agent, created_at, last_activity_at, expires_at)
        VALUES (%s, %s, %s::inet, %s, %s, %s, %s)
        """, (_token_hash(token), user["user_id"], client_ip, truncate(user_agent, 500), now, now, expires_at))
    _history(conn, user["user_id"], login_id, client_ip, "SUCCESS", None)
    return token, user, expires_at


def _login_failed(conn, user, client_ip, now):
    """실패 횟수 기록 (No 7), 기준 횟수 이상이면 일정 시간 제한 + 관리자 이력 (No 8)."""
    limit = int(get_setting(conn, "auth.lock_fail_count", 5))
    minutes = int(get_setting(conn, "auth.lock_minutes", 15))
    count = user["failed_login_count"] + 1
    lock = count >= limit
    locked_until = now + timedelta(minutes=minutes) if lock else None
    conn.execute("UPDATE admin_user SET failed_login_count = %s, locked_until = %s, updated_at = now() "
                 "WHERE user_id = %s", (count, locked_until, user["user_id"]))
    _history(conn, user["user_id"], user["login_id"], client_ip, "FAIL", "BAD_PASSWORD")
    if lock:
        _history(conn, user["user_id"], user["login_id"], client_ip, "LOCKED", "LOCKED")
        audit(conn, MENU, AUDIT_LOCK, "admin_user", user["user_id"],
              {"failed_login_count": user["failed_login_count"]},
              {"failed_login_count": count, "locked_until": iso(locked_until)},
              f"로그인 {count}회 연속 실패로 {minutes}분간 제한: {user['login_id']}", user_id=None)


def _history(conn, user_id, login_id, client_ip, result, fail_reason):
    conn.execute(
        "INSERT INTO login_history (user_id, input_login_id, client_ip, result, fail_reason) "
        "VALUES (%s, %s, %s::inet, %s, %s)",
        (user_id, truncate(login_id, 50), client_ip or "0.0.0.0", result, fail_reason))


def _idle_minutes(conn):
    return int(get_setting(conn, "auth.session_idle_min", 30))


# ───────────── 세션 (No 9–16) ─────────────

def load_session(conn, token, client_ip, touch=True):
    """쿠키 토큰 → (세션, 사용자). 없거나 무효 · 만료면 None.

    마지막 활동 후 auth.session_idle_min 분이 지나면 만료 처리하고 login_history 에 EXPIRED 를 남긴다 (No 16).
    touch=True 이면 마지막 활동 시각과 만료 시각을 늦춘다 (페이지 이동마다 갱신, No 14).
    """
    if not token:
        return None
    row = conn.execute(
        """
        SELECT s.*, u.login_id, u.display_name, u.role, u.is_active, u.password_changed_at, u.last_login_at
          FROM admin_session s JOIN admin_user u ON u.user_id = s.user_id
         WHERE s.token_hash = %s
        """, (_token_hash(token),)).fetchone()
    if row is None or row["revoked_at"] is not None:
        return None
    now = now_utc()
    if not row["is_active"]:
        conn.execute("UPDATE admin_session SET revoked_at = now() WHERE session_id = %s", (row["session_id"],))
        return None
    if row["expires_at"] <= now:
        conn.execute("UPDATE admin_session SET revoked_at = expires_at WHERE session_id = %s", (row["session_id"],))
        _history(conn, row["user_id"], row["login_id"], client_ip or str(row["client_ip"]), "EXPIRED", None)
        return None
    if touch:
        expires_at = now + timedelta(minutes=_idle_minutes(conn))
        conn.execute("UPDATE admin_session SET last_activity_at = %s, expires_at = %s WHERE session_id = %s",
                     (now, expires_at, row["session_id"]))
        row = {**row, "last_activity_at": now, "expires_at": expires_at}
    return row


def logout(conn, token, client_ip):
    """서버 측 세션 즉시 무효화 (No 11)."""
    if not token:
        return
    row = conn.execute(
        """
        UPDATE admin_session s SET revoked_at = now()
          FROM admin_user u
         WHERE s.token_hash = %s AND s.revoked_at IS NULL AND u.user_id = s.user_id
        RETURNING s.user_id, u.login_id
        """, (_token_hash(token),)).fetchone()
    if row:
        _history(conn, row["user_id"], row["login_id"], client_ip, "LOGOUT", None)


def me(session):
    return {
        "userId": session["user_id"],
        "loginId": session["login_id"],
        "displayName": session["display_name"],
        "role": session["role"],
        "roleLabel": ROLE_LABELS.get(session["role"], session["role"]),
        "lastLoginAt": iso(session["last_login_at"]),
        "passwordChangedAt": iso(session["password_changed_at"]),
        "expiresAt": iso(session["expires_at"]),
    }


# ───────────── 비밀번호 변경 (No 20–22) ─────────────

def change_password(conn, user_id, current, new, confirm):
    if not current or not new:
        raise ApiError.bad_request("현재 비밀번호와 새 비밀번호를 입력하세요.")
    if confirm is not None and new != confirm:
        raise ApiError.bad_request("새 비밀번호와 확인 값이 다릅니다.")
    user = conn.execute("SELECT * FROM admin_user WHERE user_id = %s FOR UPDATE", (user_id,)).fetchone()
    if user is None:
        raise ApiError.not_found("사용자")
    if not verify_password(current, user["password_hash"]):
        raise ApiError.bad_request("현재 비밀번호가 일치하지 않습니다.")
    if current == new:
        raise ApiError.bad_request("새 비밀번호는 현재 비밀번호와 달라야 합니다.")
    check_complexity(conn, new)
    conn.execute("UPDATE admin_user SET password_hash = %s, password_changed_at = now(), updated_at = now() "
                 "WHERE user_id = %s", (hash_password(new), user_id))
    # 해시 · 평문은 이력에 남기지 않는다 (No 5)
    audit(conn, MENU, AUDIT_PASSWORD_CHANGE, "admin_user", user_id, None, None,
          f"비밀번호 변경: {user['login_id']}")
