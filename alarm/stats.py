"""시간별 이벤트 집계 (TB_23 stat_event_hourly).

대시보드 · 보고서가 대량의 정규화 이벤트를 매번 GROUP BY 하지 않도록 매시 정각 직후 직전 1시간을 집계한다.
- 키: (bucket_hour, target_id, event_type_code, severity) — 등급 미부여는 'NONE'
- 탐지 · 등급 재정의로 등급이 바뀔 수 있어 최근 몇 시간은 매번 다시 집계하고, 재정의 승인 시 해당 시간대를 다시 집계한다.
- 아직 집계되지 않은 시간대(현재 진행 중인 시간 포함)는 counts() 가 정규화 이벤트에서 직접 센다.
"""
from datetime import timedelta

from .common import now_utc

RECENT_HOURS = 3        # 매 실행마다 다시 집계하는 최근 완료 시간 수
BACKFILL_HOURS = 24 * 7  # 집계가 비어 있을 때 거슬러 채우는 최대 범위


def floor_hour(t):
    return t.replace(minute=0, second=0, microsecond=0)


def aggregate_hour(conn, bucket):
    """bucket(정시) ~ +1시간 을 다시 집계 (해당 시간대 행을 지우고 새로 넣는다)."""
    end = bucket + timedelta(hours=1)
    conn.execute("DELETE FROM stat_event_hourly WHERE bucket_hour = %s", (bucket,))
    conn.execute(
        """
        INSERT INTO stat_event_hourly (bucket_hour, target_id, event_type_code, severity, event_count, raw_log_count)
        SELECT %s, target_id, event_type_code, coalesce(severity, 'NONE'), count(*), count(DISTINCT raw_log_id)
          FROM normalized_event
         WHERE event_time >= %s AND event_time < %s
         GROUP BY target_id, event_type_code, coalesce(severity, 'NONE')
        """, (bucket, bucket, end))


def aggregate_range(conn, start, end):
    """start ~ end 가 걸친 모든 완료된 시간대를 다시 집계 (등급 재정의 승인 후 등)."""
    current = floor_hour(now_utc())
    bucket = floor_hour(start)
    while bucket <= end and bucket < current:
        aggregate_hour(conn, bucket)
        bucket += timedelta(hours=1)


def run(conn):
    """완료된 시간대 중 아직 집계 안 된 시간(최대 7일) + 최근 RECENT_HOURS 시간을 집계. 집계한 시간 수."""
    current = floor_hour(now_utc())
    last = conn.execute("SELECT max(bucket_hour) AS b FROM stat_event_hourly").fetchone()["b"]
    if last is None:  # 집계가 하나도 없으면 최근 7일 안의 첫 이벤트부터
        first = conn.execute("SELECT min(event_time) AS t FROM normalized_event WHERE event_time >= %s",
                             (current - timedelta(hours=BACKFILL_HOURS),)).fetchone()["t"]
        start = current if first is None else floor_hour(first)
    else:
        start = max(last + timedelta(hours=1), current - timedelta(hours=BACKFILL_HOURS))
    start = min(start, current - timedelta(hours=RECENT_HOURS))
    count = 0
    bucket = start
    while bucket < current:
        aggregate_hour(conn, bucket)
        bucket += timedelta(hours=1)
        count += 1
    return count


def counts(conn, start, end, groups=(), where=("", "", ())):
    """[start, end) 의 이벤트 건수를 그룹별로 {(값, …): 건수}.

    완료 · 집계된 시간대는 stat_event_hourly(s), 나머지(앞뒤 자투리 · 아직 집계 안 된 시간)는 normalized_event(e)에서 센다.
    groups: [(이름, stat 식, 원본 식)] 예: [("sev", "s.severity", "coalesce(e.severity, 'NONE')")]
    where : (stat 조건, 원본 조건, 인자) — 조건은 " AND ..." 형태. 두 쪽 모두 event_type 을 et 로 조인해 둔다.
    """
    last = conn.execute("SELECT max(bucket_hour) AS b FROM stat_event_hourly").fetchone()["b"]
    first_full = floor_hour(start) if floor_hour(start) == start else floor_hour(start) + timedelta(hours=1)
    cutoff = floor_hour(end) if last is None else min(floor_hour(end), last + timedelta(hours=1))
    names = [g[0] for g in groups]
    stat_where, live_where, args = where
    totals = {}

    def query(sql, params):
        for r in conn.execute(sql, params).fetchall():
            key = tuple(r[n] for n in names)
            totals[key] = totals.get(key, 0) + int(r["cnt"] or 0)

    def select(index):
        return "".join(f"{g[index]} AS {g[0]}, " for g in groups)

    group_by = f" GROUP BY {', '.join(names)}" if names else ""
    live = [(start, end)]
    if last is not None and first_full < cutoff:
        query(f"SELECT {select(1)}sum(s.event_count) AS cnt FROM stat_event_hourly s "
              f"LEFT JOIN event_type et ON et.event_type_code = s.event_type_code "
              f"WHERE s.bucket_hour >= %s AND s.bucket_hour < %s{stat_where}{group_by}",
              (first_full, cutoff, *args))
        live = [(start, first_full), (cutoff, end)]
    for a, b in live:
        if a < b:
            query(f"SELECT {select(2)}count(*) AS cnt FROM normalized_event e "
                  f"LEFT JOIN event_type et ON et.event_type_code = e.event_type_code "
                  f"WHERE e.event_time >= %s AND e.event_time < %s{live_where}{group_by}",
                  (a, b, *args))
    return totals
