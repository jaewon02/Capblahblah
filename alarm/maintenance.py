"""파티션 · 보관 정책 (WBS 2.6 · No 219–221 · LG_01_06).

- 월 파티션 자동 생성: raw_log · parse_result · normalized_event 의 이번 달부터 AHEAD_MONTHS 개월 뒤까지 (경계는 UTC)
- 보관 기간 경과 삭제: 상한 경계가 (현재 - log.retention_days) 이전인 파티션을 통째로 DROP (명세서 개요 '삭제 정책')
  실행 시각은 log.purge_time (KST, 예: "03:00").
- 사용자 수동 삭제 (시트1 LG_01_06): 관리자가 지난 달을 골라 세 테이블의 해당 월 파티션을 함께 DROP.
  이번 달 · 앞으로 올 달은 적재 중이라 삭제할 수 없다.
"""
import logging
import re
from datetime import datetime, timedelta, timezone

from .common import AUDIT_DELETE, ApiError, audit, get_setting, now_utc

log = logging.getLogger(__name__)

PARTITIONED = ("raw_log", "parse_result", "normalized_event")
AHEAD_MONTHS = 3
_BOUND = re.compile(r"FROM \('([^']+)'\) TO \('([^']+)'\)")


def _month_start(t):
    return t.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def _add_month(t, n=1):
    y, m = divmod(t.month - 1 + n, 12)
    return t.replace(year=t.year + y, month=m + 1)


def ensure_partitions(conn, ahead=AHEAD_MONTHS):
    """빠진 월 파티션을 만든다. 만든 파티션 이름 목록."""
    created = []
    start = _month_start(now_utc().astimezone(timezone.utc))
    existing = {r["name"] for r in conn.execute(
        "SELECT c.relname AS name FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
        "JOIN pg_class p ON p.oid = i.inhparent WHERE p.relname = ANY(%s)", (list(PARTITIONED),)).fetchall()}
    for n in range(ahead + 1):
        m = _add_month(start, n)
        for table in PARTITIONED:
            name = f"{table}_{m:%Y_%m}"
            if name in existing:
                continue
            conn.execute(f"CREATE TABLE IF NOT EXISTS {name} PARTITION OF {table} "
                         f"FOR VALUES FROM ('{m.isoformat()}') TO ('{_add_month(m).isoformat()}')")
            created.append(name)
    if created:
        log.info("월 파티션 생성: %s", ", ".join(created))
    return created


def partitions(conn):
    """파티션 목록: 테이블 · 이름 · 기간 · 크기 · 추정 행 수 (로그 저장 현황 화면)."""
    rows = conn.execute(
        """
        SELECT p.relname AS parent, c.relname AS name, pg_get_expr(c.relpartbound, c.oid) AS bound,
               pg_total_relation_size(c.oid) AS bytes, greatest(c.reltuples, 0)::bigint AS est_rows
          FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent
         WHERE p.relname = ANY(%s) ORDER BY c.relname
        """, (list(PARTITIONED),)).fetchall()
    out = []
    for r in rows:
        m = _BOUND.search(r["bound"] or "")
        lower = upper = None
        if m:
            lower, upper = (datetime.fromisoformat(x.replace(" ", "T")) for x in m.groups())
            lower, upper = (x if x.tzinfo else x.replace(tzinfo=timezone.utc) for x in (lower, upper))
        out.append({"table": r["parent"], "name": r["name"], "from": lower, "to": upper, "bytes": r["bytes"],
                    "estimatedRows": r["est_rows"]})
    return out


def purge(conn, user_id=None):
    """보관 기간이 지난 파티션 DROP. 삭제한 파티션 이름 목록 (관리자 이력에 기록)."""
    days = int(get_setting(conn, "log.retention_days", 90))
    cutoff = now_utc() - timedelta(days=days)
    dropped = [p for p in partitions(conn) if p["to"] is not None and p["to"] <= cutoff]
    for p in dropped:
        conn.execute(f"DROP TABLE IF EXISTS {p['name']}")
    if dropped:
        names = [p["name"] for p in dropped]
        audit(conn, "시스템 설정", AUDIT_DELETE, "raw_log", None, {"partitions": names},
              {"retention_days": days, "cutoff": cutoff.isoformat()},
              f"보관 기간({days}일) 경과 로그 파티션 삭제: {', '.join(names)}", user_id=user_id)
        log.info("보관 기간 경과 파티션 삭제: %s", ", ".join(names))
    return [p["name"] for p in dropped]


def drop_month(conn, month):
    """사용자 수동 삭제: month('YYYY_MM')의 raw_log · parse_result · normalized_event 파티션을 DROP (관리자 이력 기록)."""
    if not re.fullmatch(r"\d{4}_(0[1-9]|1[0-2])", month or ""):
        raise ApiError.bad_request("삭제할 월은 YYYY_MM 형식입니다.")
    start = datetime(int(month[:4]), int(month[5:]), 1, tzinfo=timezone.utc)
    if start >= _month_start(now_utc()):
        raise ApiError.bad_request("이번 달과 앞으로 올 달의 로그는 적재 중이라 삭제할 수 없습니다.")
    names = [p["name"] for p in partitions(conn) if p["name"].endswith(f"_{month}")]
    if not names:
        raise ApiError.not_found(f"{month} 로그 파티션")
    rows = {}
    for name in names:
        rows[name] = conn.execute(f"SELECT count(*) AS n FROM {name}").fetchone()["n"]
        conn.execute(f"DROP TABLE {name}")
    audit(conn, "시스템 설정", AUDIT_DELETE, "raw_log", month, {"partitions": rows}, None,
          f"로그 수동 삭제: {month[:4]}-{month[5:]} ({', '.join(f'{k} {v:,}건' for k, v in rows.items())})")
    log.info("로그 수동 삭제: %s", ", ".join(names))
    return {"month": month, "dropped": names, "rows": rows}
