"""관리 명령.

    python -m alarm.cli create-user <login_id> [--role ADMIN|ANALYST|VIEWER] [--name 표시이름]
    python -m alarm.cli reset-password <login_id>

schema.sql · data.sql 만 적용한 새 DB 에는 관리자 계정이 없으므로 처음 1회 create-user 로 ADMIN 을 만든다.
비밀번호는 화면에 표시하지 않고 입력받으며, 비밀번호 정책(auth.password_min_length · 영문 · 숫자 · 특수문자)을 따른다.
"""
import argparse
import getpass
import sys

from . import auth, db
from .common import AUDIT_CREATE, AUDIT_PASSWORD_CHANGE, ApiError, audit
from .config import Config


def _password(conn):
    while True:
        pw = getpass.getpass("비밀번호: ")
        if pw != getpass.getpass("비밀번호 확인: "):
            print("두 값이 다릅니다. 다시 입력하십시오.")
            continue
        try:
            auth.check_complexity(conn, pw)
            return pw
        except ApiError as e:
            print(e.message)


def create_user(login_id, role, name):
    with db.transaction() as conn:
        if conn.execute("SELECT 1 FROM admin_user WHERE login_id = %s", (login_id,)).fetchone():
            sys.exit(f"이미 있는 계정입니다: {login_id}")
        pw = _password(conn)
        row = conn.execute(
            "INSERT INTO admin_user (login_id, password_hash, display_name, role) VALUES (%s, %s, %s, %s) "
            "RETURNING user_id", (login_id, auth.hash_password(pw), name or login_id, role)).fetchone()
        audit(conn, auth.MENU, AUDIT_CREATE, "admin_user", row["user_id"], None,
              {"login_id": login_id, "role": role}, f"계정 생성(관리 명령): {login_id} ({role})")
    print(f"계정을 만들었습니다: {login_id} ({role})")


def reset_password(login_id):
    with db.transaction() as conn:
        user = conn.execute("SELECT user_id FROM admin_user WHERE login_id = %s", (login_id,)).fetchone()
        if user is None:
            sys.exit(f"없는 계정입니다: {login_id}")
        pw = _password(conn)
        conn.execute("UPDATE admin_user SET password_hash = %s, password_changed_at = now(), failed_login_count = 0, "
                     "locked_until = NULL, updated_at = now() WHERE user_id = %s",
                     (auth.hash_password(pw), user["user_id"]))
        audit(conn, auth.MENU, AUDIT_PASSWORD_CHANGE, "admin_user", user["user_id"], None, None,
              f"비밀번호 재설정(관리 명령) · 잠금 해제: {login_id}")
    print(f"비밀번호를 재설정하고 로그인 제한을 풀었습니다: {login_id}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m alarm.cli", description="경보기 SIEM 관리 명령")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create-user", help="로그인 계정 생성")
    c.add_argument("login_id")
    c.add_argument("--role", choices=auth.ROLES, default="ADMIN")
    c.add_argument("--name", help="표시 이름 (기본: 로그인 ID)")
    r = sub.add_parser("reset-password", help="비밀번호 재설정 · 로그인 제한 해제")
    r.add_argument("login_id")
    args = p.parse_args(argv)

    db.init({k: getattr(Config, k) for k in ("DB_HOST", "DB_PORT", "DB_NAME", "DB_USERNAME", "DB_PASSWORD")})
    if args.cmd == "create-user":
        create_user(args.login_id, args.role, args.name)
    else:
        reset_password(args.login_id)


if __name__ == "__main__":
    main()
