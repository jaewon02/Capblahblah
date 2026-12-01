"""1분 주기 백그라운드 작업.

- 시간별 이벤트 집계 (stat_event_hourly, 매시 정각 이후 직전 시간)
- REST API 배치 수집 (collect_target.collect_cron 이 맞는 대상, No 40)
- 보관 기간 경과 로그 삭제 (log.purge_time, KST) · 다음 달 파티션 생성 (WBS 2.6)
- 데이터베이스 · API 수집기 상태 갱신 (service_status, No 229–231)
"""
import logging
import threading

from . import collect, db, maintenance, settings, stats
from .common import KST, get_setting, now_utc, truncate

log = logging.getLogger(__name__)


class MinuteJobs:
    def __init__(self):
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="minute-jobs", daemon=True)
        self._last_minute = None
        self._purged_on = None
        self._rest_running = set()

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _loop(self):
        if self._stop.wait(2):
            return
        self._safe("파티션 생성", lambda: self._tx(maintenance.ensure_partitions))
        while True:
            minute = now_utc().replace(second=0, microsecond=0)
            if minute != self._last_minute:
                self._last_minute = minute
                self.run_minute(minute)
            if self._stop.wait(5):
                return

    def run_minute(self, minute):
        self._safe("DB 상태", lambda: self._tx(settings.db_heartbeat))
        self._safe("시간별 집계", lambda: self._tx(stats.run))
        self._safe("REST API 수집", lambda: self._rest(minute))
        self._safe("보관 정책", lambda: self._purge(minute))

    @staticmethod
    def _tx(fn):
        with db.transaction() as conn:
            return fn(conn)

    @staticmethod
    def _safe(name, fn):
        try:
            fn()
        except Exception:  # noqa: BLE001 — 한 작업 실패가 다른 작업을 멈추면 안 된다
            log.exception("%s 작업 실패", name)

    def _rest(self, minute):
        with db.transaction() as conn:
            due = collect.due_rest_targets(conn, minute)
            total = conn.execute("SELECT count(*) AS n FROM collect_target WHERE collect_method = 'REST_API' "
                                 "AND is_active AND deleted_at IS NULL").fetchone()["n"]
        for t in due:
            if t["target_id"] in self._rest_running:
                continue
            self._rest_running.add(t["target_id"])
            threading.Thread(target=self._rest_one, args=(t,), name=f"rest-{t['target_id']}", daemon=True).start()
        if total:
            self._rest_heartbeat()

    def _rest_one(self, target):
        try:
            result = collect.run_rest(target["target_id"], "AUTO")
            log.info("REST API 수집 %s: %s %d건", target["name"], result["status"], result["collectedCount"])
        except Exception:  # noqa: BLE001
            log.exception("REST API 수집 실패: %s", target["name"])
        finally:
            self._rest_running.discard(target["target_id"])
            self._rest_heartbeat()

    @staticmethod
    def _rest_heartbeat():
        """API 수집기 상태: 대상별 마지막 작업이 실패면 DEGRADED."""
        with db.transaction() as conn:
            rows = conn.execute(
                """
                SELECT DISTINCT ON (j.target_id) t.name, j.status, j.error_cause, j.error_message
                  FROM collect_job j JOIN collect_target t ON t.target_id = j.target_id
                 WHERE j.collect_method = 'REST_API' AND t.deleted_at IS NULL AND t.is_active
                 ORDER BY j.target_id, j.started_at DESC
                """).fetchall()
            failed = [r for r in rows if r["status"] in ("FAIL", "PARTIAL")]
            status = "DEGRADED" if failed else "UP"
            message = (" · ".join(f"{r['name']}: {r['error_cause']} ({r['error_message']})" for r in failed)
                       if failed else f"REST API 대상 {len(rows)}곳 정상")
            conn.execute(
                """
                INSERT INTO service_status (service_code, name, status, version, message, last_heartbeat_at)
                VALUES ('API_COLLECTOR', 'API 수집기', %s, '0.1.0', %s, now())
                ON CONFLICT (service_code) DO UPDATE SET status = EXCLUDED.status, message = EXCLUDED.message,
                       last_heartbeat_at = now()
                """, (status, truncate(message, 300)))

    def _purge(self, minute):
        local = minute.astimezone(KST)
        with db.transaction() as conn:
            at = str(get_setting(conn, "log.purge_time", "03:00"))
            if local.strftime("%H:%M") != at or self._purged_on == local.date():
                return
            self._purged_on = local.date()
            maintenance.ensure_partitions(conn)
            maintenance.purge(conn)
