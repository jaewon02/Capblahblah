"""설정값. 모두 환경변수로 바꿀 수 있다."""
import os
from datetime import datetime, timezone


def _bool(name, default):
    v = os.environ.get(name)
    return default if v is None else v.strip().lower() in ("1", "true", "yes", "on")


def _datetime(name):
    """ISO-8601 시각. 시간대가 없으면 KST(+09:00)로 본다."""
    v = (os.environ.get(name) or "").strip()
    if not v:
        return None
    t = datetime.fromisoformat(v)
    if t.tzinfo is None:
        from zoneinfo import ZoneInfo
        t = t.replace(tzinfo=ZoneInfo("Asia/Seoul"))
    return t.astimezone(timezone.utc)


class Config:
    # DBMS: PostgreSQL 16 (테이블 명세서 개요). 스키마는 db/schema.sql · data.sql 을 먼저 적용.
    DB_HOST = os.environ.get("DB_HOST", "localhost")
    DB_PORT = int(os.environ.get("DB_PORT", "5432"))
    DB_NAME = os.environ.get("DB_NAME", "siem")
    DB_USERNAME = os.environ.get("DB_USERNAME", "siem")
    DB_PASSWORD = os.environ.get("DB_PASSWORD", "")

    # dev: /api/dev/** (테스트 이벤트 생성 · 탐지 즉시 실행) 활성화. 운영은 APP_PROFILE=prod
    PROFILE = os.environ.get("APP_PROFILE", "dev")

    # 탐지 엔진: 실행 주기(초), 1회 읽는 이벤트 수, 기동 시 다시 확인할 과거 범위(분)
    DETECTION_ENABLED = _bool("DETECTION_ENABLED", True)
    DETECTION_INTERVAL_SEC = float(os.environ.get("DETECTION_INTERVAL_SEC", "10"))
    DETECTION_BATCH_SIZE = int(os.environ.get("DETECTION_BATCH_SIZE", "1000"))
    DETECTION_STARTUP_LOOKBACK_MIN = int(os.environ.get("DETECTION_STARTUP_LOOKBACK_MIN", "60"))

    # 로그인 세션 쿠키. HTTPS 로 운영하면 SESSION_COOKIE_SECURE=true
    SESSION_COOKIE_NAME = "SIEM_SESSION"
    SESSION_COOKIE_SECURE = _bool("SESSION_COOKIE_SECURE", False)

    # 백그라운드 작업: 파싱(수집 직후 자동 파싱), 시간별 집계 · REST API 배치 · 보관 정책 · 상태 갱신
    JOBS_ENABLED = _bool("JOBS_ENABLED", True)
    PARSE_INTERVAL_SEC = float(os.environ.get("PARSE_INTERVAL_SEC", "5"))
    PARSE_BATCH_SIZE = int(os.environ.get("PARSE_BATCH_SIZE", "2000"))

    # Syslog 수신기 (No 39). 514 는 관리자 권한이 필요해 기본 5514. 수집 대상 syslog_port 와 맞춰 장비 쪽 전송 포트를 설정
    SYSLOG_ENABLED = _bool("SYSLOG_ENABLED", True)
    SYSLOG_HOST = os.environ.get("SYSLOG_HOST", "0.0.0.0")
    SYSLOG_UDP_PORT = int(os.environ.get("SYSLOG_UDP_PORT", "5514"))
    SYSLOG_TCP_PORT = int(os.environ.get("SYSLOG_TCP_PORT", "5514"))

    # 파일 저장소: 업로드 로그 파일(upload_file.stored_path) · 보고서 파일(report.file_path)의 기준 폴더
    STORAGE_DIR = os.environ.get("STORAGE_DIR", os.path.join(os.getcwd(), "storage"))
    UPLOAD_MAX_MB = int(os.environ.get("UPLOAD_MAX_MB", "50"))
    # 로그 저장 현황(No 223)의 '전체 용량'. DB 서버 디스크를 직접 알 수 없어 할당량으로 계산
    STORAGE_QUOTA_GB = float(os.environ.get("STORAGE_QUOTA_GB", "100"))

    # 대시보드 · 보고서의 '현재' 기준 시각 (예: 2026-11-16T16:00:00+09:00). 더미 데이터 시험용, 비우면 실제 현재 시각
    REFERENCE_TIME = _datetime("REFERENCE_TIME")
