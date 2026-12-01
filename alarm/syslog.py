"""Syslog 기반 로그 수신 (WBS 3.3 · No 38–39).

UDP · TCP 로 받은 메시지를 송신 IP 로 수집 대상(SYSLOG 방식 · 사용 중)에 연결해 원문 그대로 raw_log 에 저장한다.
수신 시각과 송신 대상 정보(sender_ip)를 함께 저장하고, 파싱은 별도 단계(parser.py)가 한다.

- 등록되지 않은 IP 에서 온 메시지는 버린다(건수만 상태 메시지에 표시).
- 받은 즉시 쓰지 않고 1초마다 묶어서 저장한다 (대량 수신 시 트랜잭션 수를 줄이기 위함).
- RFC 5424/3164 의 <PRI> 머리는 떼고 저장한다 (원문 화면 · 파싱 규칙은 "Nov 16 15:33:41 host ..." 형식 기준).
- TLS(6514) 는 인증서 설정이 필요해 이 수신기에서는 받지 않는다. 장비 쪽에서 TCP 로 보내거나 rsyslog 중계를 쓴다.
"""
import logging
import re
import socketserver
import threading
from collections import defaultdict

from . import collect, db
from .common import now_utc, truncate

log = logging.getLogger(__name__)

SERVICE_CODE = "SYSLOG_RECEIVER"
VERSION = "0.1.0"
PRI = re.compile(r"^<\d{1,3}>(1 )?")
MAX_MESSAGE = 64 * 1024


class SyslogReceiver:
    def __init__(self, host, udp_port, tcp_port, flush_sec=1.0):
        self.host, self.udp_port, self.tcp_port = host, udp_port, tcp_port
        self.flush_sec = flush_sec
        self._buffer = defaultdict(list)   # sender_ip → [(received_at, message)]
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._servers = []
        self.received = self.stored = self.dropped = 0
        self.errors = []

    # ── 수신 ──
    def put(self, sender_ip, data):
        text = data.decode("utf-8", errors="replace").strip()
        if not text:
            return
        with self._lock:
            for line in text.splitlines():
                line = PRI.sub("", line.strip())
                if line:
                    self._buffer[sender_ip].append((now_utc(), truncate(line, MAX_MESSAGE)))
                    self.received += 1

    def start(self):
        receiver = self

        class UdpHandler(socketserver.BaseRequestHandler):
            def handle(self):
                receiver.put(self.client_address[0], self.request[0])

        class TcpHandler(socketserver.StreamRequestHandler):
            def handle(self):
                for line in self.rfile:  # 줄바꿈 구분 (RFC 6587 non-transparent framing)
                    receiver.put(self.client_address[0], line)

        class ThreadingUdp(socketserver.ThreadingMixIn, socketserver.UDPServer):
            daemon_threads = True
            allow_reuse_address = True

        class ThreadingTcp(socketserver.ThreadingMixIn, socketserver.TCPServer):
            daemon_threads = True
            allow_reuse_address = True

        for name, cls, handler, port in (("UDP", ThreadingUdp, UdpHandler, self.udp_port),
                                         ("TCP", ThreadingTcp, TcpHandler, self.tcp_port)):
            try:
                server = cls((self.host, port), handler)
            except OSError as e:
                self.errors.append(f"{name} {port} 열기 실패({e.strerror or e})")
                log.error("Syslog %s %s 포트를 열 수 없습니다: %s", name, port, e)
                continue
            self._servers.append((name, port, server))
            threading.Thread(target=server.serve_forever, name=f"syslog-{name.lower()}", daemon=True).start()
        threading.Thread(target=self._flush_loop, name="syslog-writer", daemon=True).start()
        log.info("Syslog 수신 시작: %s", ", ".join(f"{n} {p}" for n, p, _ in self._servers) or "(없음)")

    def stop(self):
        self._stop.set()
        for _, _, server in self._servers:
            server.shutdown()

    # ── 저장 ──
    def _flush_loop(self):
        beat = 0
        while not self._stop.wait(self.flush_sec):
            try:
                self.flush()
            except Exception:  # noqa: BLE001 — 저장 실패가 수신을 멈추면 안 된다
                log.exception("Syslog 저장 실패")
            beat += 1
            if beat % 10 == 0:  # 약 10초마다 상태 갱신
                self.heartbeat()

    def flush(self):
        with self._lock:
            pending, self._buffer = self._buffer, defaultdict(list)
        if not pending:
            return
        with db.transaction() as conn:
            targets = collect.syslog_targets(conn)
            for sender_ip, items in pending.items():
                target = targets.get(sender_ip)
                if target is None:
                    self.dropped += len(items)
                    continue
                job_id = collect.syslog_job(conn, target)
                stored = dup = 0
                # 같은 묶음 안에서도 수신 시각을 메시지마다 남긴다
                for received_at in sorted({t for t, _ in items}):
                    s, d = collect.ingest(conn, target, job_id, [m for t, m in items if t == received_at],
                                          received_at, sender_ip)
                    stored += s
                    dup += d
                collect.add_to_job(conn, job_id, stored, dup)
                self.stored += stored

    def heartbeat(self):
        ports = " · ".join(f"{n} {p}" for n, p, _ in self._servers)
        status = "UP" if self._servers and not self.errors else ("DEGRADED" if self._servers else "DOWN")
        message = f"{ports or '수신 포트 없음'} 수신 중 · 저장 {self.stored}건"
        if self.dropped:
            message += f" · 미등록 IP 제외 {self.dropped}건"
        if self.errors:
            message += " · " + ", ".join(self.errors)
        try:
            with db.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO service_status (service_code, name, status, version, message, last_heartbeat_at)
                    VALUES (%s, 'Syslog 수신기', %s, %s, %s, now())
                    ON CONFLICT (service_code) DO UPDATE
                       SET status = EXCLUDED.status, version = EXCLUDED.version,
                           message = EXCLUDED.message, last_heartbeat_at = EXCLUDED.last_heartbeat_at
                    """, (SERVICE_CODE, status, VERSION, truncate(message, 300)))
        except Exception as e:  # noqa: BLE001
            log.warning("service_status 갱신 실패: %s", e)
