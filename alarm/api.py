"""JSON API (/api/**). 오류는 {"message": "..."} 형식.

모든 요청은 로그인 세션(쿠키)이 필요하다 (로그인 · 로그아웃 제외).
역할 (코드 정의 시트): ADMIN 설정 변경 · 재정의 승인 / ANALYST 경보 처리 · 재정의 요청 / VIEWER 조회 전용
"""
import psycopg
from flask import Blueprint, current_app, g, jsonify, request, send_file
from psycopg_pool import PoolTimeout
from werkzeug.exceptions import HTTPException

from . import (
    alerts, analysis, auth, collect, dashboard, db, logs, maintenance, parser, reports, rules, settings, threats,
)
from .common import ApiError, parse_date

bp = Blueprint("api", __name__, url_prefix="/api")

ADMIN = ("ADMIN",)
WRITERS = ("ADMIN", "ANALYST")
PUBLIC_ENDPOINTS = {"api.auth_login", "api.auth_logout"}
NO_TOUCH_ENDPOINTS = {"api.auth_me"}  # 세션 확인(남은 시간 표시)은 활동으로 보지 않는다


def roles(*allowed):
    """이 API 를 쓸 수 있는 역할. 지정하지 않으면 GET 은 모두, 그 외는 ADMIN · ANALYST."""
    def mark(fn):
        fn.allowed_roles = allowed
        return fn
    return mark


def self_service(fn):
    """본인 설정(비밀번호 · 화면 설정)은 조회 전용 계정도 바꿀 수 있다."""
    fn.allowed_roles = ("ADMIN", "ANALYST", "VIEWER")
    return fn


@bp.before_request
def require_login():
    if request.endpoint in PUBLIC_ENDPOINTS or request.endpoint is None:
        return
    token = request.cookies.get(current_app.config["SESSION_COOKIE_NAME"])
    # 화면의 주기적 새로 고침(X-Background: 1)은 활동으로 보지 않아 미사용 자동 로그아웃(No 16)이 동작한다
    touch = request.endpoint not in NO_TOUCH_ENDPOINTS and request.headers.get("X-Background") != "1"
    with db.transaction() as conn:
        session = auth.load_session(conn, token, request.remote_addr, touch=touch)
    if session is None:
        raise ApiError(401, "로그인이 필요합니다. 세션이 만료되었으면 다시 로그인하십시오.")
    g.user = session
    view = current_app.view_functions.get(request.endpoint)
    allowed = getattr(view, "allowed_roles", None)
    if allowed is None and request.method not in ("GET", "HEAD"):
        allowed = WRITERS
    if allowed is not None and session["role"] not in allowed:
        raise ApiError.forbidden()


def _body():
    data = request.get_json(silent=True)
    if data is None:
        raise ApiError.bad_request("입력값을 확인하세요.")
    return data


def _int_arg(name, default=None):
    v = request.args.get(name)
    if v in (None, ""):
        return default
    try:
        return int(v)
    except ValueError:
        raise ApiError.bad_request(f"{name} 값은 숫자여야 합니다.") from None


# ───────────── 공통 코드 (선택 목록) ─────────────

def log_types(conn):
    rows = conn.execute("SELECT * FROM log_type ORDER BY sort_order, log_type_code").fetchall()
    return [{"logTypeCode": r["log_type_code"], "name": r["name"], "sortOrder": r["sort_order"]} for r in rows]


def event_types(conn):
    rows = conn.execute("SELECT * FROM event_type ORDER BY log_type_code, event_type_code").fetchall()
    return [{
        "eventTypeCode": r["event_type_code"], "name": r["name"], "logTypeCode": r["log_type_code"],
        "attackType": r["attack_type"], "mitreTechnique": r["mitre_technique"],
        "defaultSeverity": r["default_severity"],
    } for r in rows]


@bp.get("/codes/log-types")
def api_log_types():
    with db.transaction() as conn:
        return jsonify(log_types(conn))


@bp.get("/codes/event-types")
def api_event_types():
    with db.transaction() as conn:
        return jsonify(event_types(conn))


# ───────────── 탐지 규칙 (5.1) ─────────────

@bp.get("/rules")
def rule_list():
    with db.transaction() as conn:
        return jsonify(rules.list_rules(conn))


@bp.get("/rules/<int:rule_id>")
def rule_get(rule_id):
    with db.transaction() as conn:
        return jsonify(rules.get_rule(conn, rule_id))


@bp.post("/rules")
@roles(*ADMIN)
def rule_create():
    body = _body()
    with db.transaction() as conn:
        return jsonify(rules.create_rule(conn, body)), 201


@bp.put("/rules/<int:rule_id>")
@roles(*ADMIN)
def rule_update(rule_id):
    body = _body()
    with db.transaction() as conn:
        return jsonify(rules.update_rule(conn, rule_id, body))


@bp.patch("/rules/<int:rule_id>/active")
@roles(*ADMIN)
def rule_active(rule_id):
    active = _body().get("active")
    if not isinstance(active, bool):
        raise ApiError.bad_request("active 값은 true 또는 false 여야 합니다.")
    with db.transaction() as conn:
        return jsonify(rules.set_active(conn, rule_id, active))


@bp.delete("/rules/<int:rule_id>")
@roles(*ADMIN)
def rule_delete(rule_id):
    with db.transaction() as conn:
        rules.delete_rule(conn, rule_id)
    return "", 204


# ───────────── 탐지 결과 (5.3) ─────────────

@bp.get("/threats")
def threat_list():
    with db.transaction() as conn:
        return jsonify(threats.search(
            conn, rule_id=_int_arg("ruleId"), severity=request.args.get("severity") or None,
            page=_int_arg("page", 0), size=_int_arg("size", 50)))


@bp.get("/threats/<int:threat_id>")
def threat_detail(threat_id):
    with db.transaction() as conn:
        return jsonify(threats.detail(conn, threat_id))


# ───────────── 경보 (5.4) ─────────────

@bp.get("/alerts")
def alert_list():
    """예: GET /api/alerts?status=NEW&severity=HIGH&from=2026-11-23&to=2026-11-24 (날짜는 KST)"""
    cond = alerts.parse_search(request.args)
    with db.transaction() as conn:
        return jsonify(alerts.search(conn, cond, _int_arg("page", 0), _int_arg("size", 50)))


@bp.get("/alerts/summary")
def alert_summary():
    cond = alerts.parse_search(request.args)
    with db.transaction() as conn:
        return jsonify(alerts.summary(conn, cond))


@bp.get("/alerts/<int:alert_id>")
def alert_get(alert_id):
    with db.transaction() as conn:
        return jsonify(alerts.get(conn, alert_id))


@bp.get("/alerts/<int:alert_id>/history")
def alert_history(alert_id):
    with db.transaction() as conn:
        return jsonify(alerts.histories(conn, alert_id))


@bp.patch("/alerts/<int:alert_id>/status")
def alert_status(alert_id):
    status = _body().get("status")
    with db.transaction() as conn:
        return jsonify(alerts.change_status(conn, alert_id, status))


@bp.patch("/alerts/<int:alert_id>/false-positive")
def alert_false_positive(alert_id):
    body = _body()
    fp, comment = body.get("falsePositive", False), body.get("comment")
    if not isinstance(fp, bool) or (comment is not None and not isinstance(comment, str)):
        raise ApiError.bad_request("입력값을 확인하세요.")
    with db.transaction() as conn:
        return jsonify(alerts.set_false_positive(conn, alert_id, fp, comment))


# ───────────── 1. 로그인 · 인증 (No 1–24) ─────────────

def _set_session_cookie(response, token):
    response.set_cookie(current_app.config["SESSION_COOKIE_NAME"], token, httponly=True, samesite="Lax",
                        secure=current_app.config["SESSION_COOKIE_SECURE"], path="/")
    return response


@bp.post("/auth/login")
def auth_login():
    body = _body()
    with db.transaction() as conn:
        result = auth.login(conn, body.get("loginId"), body.get("password"), request.remote_addr,
                            request.headers.get("User-Agent"))
    if result is None:  # 실패 이력은 위에서 커밋됨
        raise ApiError(401, auth.LOGIN_FAILED)
    token = result[0]
    with db.transaction() as conn:
        session = auth.load_session(conn, token, request.remote_addr, touch=False)
    return _set_session_cookie(jsonify(auth.me(session)), token)


@bp.post("/auth/logout")
def auth_logout():
    with db.transaction() as conn:
        auth.logout(conn, request.cookies.get(current_app.config["SESSION_COOKIE_NAME"]), request.remote_addr)
    response = jsonify(message="로그아웃되었습니다.")
    response.delete_cookie(current_app.config["SESSION_COOKIE_NAME"], path="/")
    return response


@bp.get("/auth/me")
def auth_me():
    return jsonify(auth.me(g.user))


@bp.put("/auth/password")
@self_service
def auth_password():
    body = _body()
    with db.transaction() as conn:
        auth.change_password(conn, g.user["user_id"], body.get("currentPassword"), body.get("newPassword"),
                             body.get("confirmPassword"))
    return jsonify(message="비밀번호를 변경했습니다.")


# ───────────── 공통 코드 ─────────────

@bp.get("/codes/collect-targets")
def api_target_codes():
    with db.transaction() as conn:
        return jsonify([{"targetId": t["targetId"], "name": t["name"], "logTypeCode": t["logTypeCode"],
                         "collectMethod": t["collectMethod"]} for t in collect.list_targets(conn)])


@bp.get("/codes/parse-categories")
def api_parse_categories():
    return jsonify([{"code": k, "name": v} for k, v in parser.CATEGORIES.items()])


# ───────────── 2. 로그 수집 관리 (No 25–54) ─────────────

@bp.get("/collect/targets")
def target_list():
    with db.transaction() as conn:
        return jsonify(collect.list_targets(conn))


@bp.get("/collect/targets/<int:target_id>")
def target_get(target_id):
    with db.transaction() as conn:
        return jsonify(collect.get_target(conn, target_id))


@bp.post("/collect/targets")
@roles(*ADMIN)
def target_create():
    body = _body()
    with db.transaction() as conn:
        return jsonify(collect.create_target(conn, body)), 201


@bp.put("/collect/targets/<int:target_id>")
@roles(*ADMIN)
def target_update(target_id):
    body = _body()
    with db.transaction() as conn:
        return jsonify(collect.update_target(conn, target_id, body))


@bp.delete("/collect/targets/<int:target_id>")
@roles(*ADMIN)
def target_delete(target_id):
    with db.transaction() as conn:
        collect.delete_target(conn, target_id)
    return "", 204


@bp.post("/collect/targets/<int:target_id>/run")
def target_run(target_id):
    """REST API 수집 대상 즉시 수집 (배치 주기를 기다리지 않음)."""
    return jsonify(collect.run_rest(target_id, "MANUAL"))


@bp.post("/collect/upload")
def collect_upload():
    """로그 파일 업로드 (multipart: file, targetId, logTypeCode)."""
    f = request.files.get("file")
    if f is None or not f.filename:
        raise ApiError.bad_request("업로드할 파일을 선택하세요.")
    target_id = _int_form("targetId")
    if target_id is None:
        raise ApiError.bad_request("수집 대상을 선택하세요.")
    with db.transaction() as conn:
        result = collect.upload(conn, current_app.config["STORAGE_DIR"], target_id, request.form.get("logTypeCode"),
                                f.filename, f.read())
    return jsonify(result), 201


@bp.get("/collect/stats")
def collect_stats():
    with db.transaction() as conn:
        return jsonify(collect.stats(conn, *_dates()))


@bp.get("/collect/jobs")
def collect_jobs():
    """수집 이력 (No 50–54). errors=true 이면 수집 오류(FAIL · PARTIAL)만 (No 48–49)."""
    start, end = _dates()
    with db.transaction() as conn:
        return jsonify(collect.jobs(
            conn, target_id=_int_arg("targetId"), status=request.args.get("status") or None, start=start, end=end,
            errors_only=request.args.get("errors") == "true", page=_int_arg("page", 0), size=_int_arg("size", 50)))


# ───────────── 3. 로그 조회 · 파싱 · 정규화 (No 55–85) ─────────────

@bp.get("/logs/raw")
def raw_list():
    start, end = _dates()
    with db.transaction() as conn:
        return jsonify(logs.raw_search(
            conn, start, end, target_id=_int_arg("targetId"), log_type=request.args.get("logTypeCode") or None,
            parse_status=request.args.get("parseStatus") or None, keyword=request.args.get("keyword") or None,
            page=_int_arg("page", 0), size=_int_arg("size", 50)))


@bp.get("/logs/raw/<int:raw_log_id>")
def raw_get(raw_log_id):
    with db.transaction() as conn:
        return jsonify(logs.raw_detail(conn, raw_log_id))


@bp.get("/logs/events")
def event_list():
    start, end = _dates()
    with db.transaction() as conn:
        return jsonify(logs.event_search(
            conn, start, end, event_type=request.args.get("eventTypeCode") or None,
            log_type=request.args.get("logTypeCode") or None, source_ip=request.args.get("sourceIp") or None,
            severity=request.args.get("severity") or None, user_account=request.args.get("userAccount") or None,
            target_id=_int_arg("targetId"), page=_int_arg("page", 0), size=_int_arg("size", 50)))


@bp.get("/logs/events/<int:event_id>")
def event_get(event_id):
    with db.transaction() as conn:
        return jsonify(logs.event_detail(conn, event_id))


@bp.get("/parse/summary")
def parse_summary():
    with db.transaction() as conn:
        return jsonify(logs.parse_summary(conn, *_dates()))


@bp.get("/parse/results")
def parse_results():
    """변환 결과 (No 85). failures=true 이면 현재 실패 상태인 로그의 마지막 시도만 (No 80)."""
    start, end = _dates()
    with db.transaction() as conn:
        return jsonify(logs.parse_results(
            conn, status=request.args.get("status") or None, start=start, end=end,
            latest_failures=request.args.get("failures") == "true",
            page=_int_arg("page", 0), size=_int_arg("size", 50)))


@bp.get("/parse/rules")
def parse_rule_list():
    with db.transaction() as conn:
        return jsonify(logs.parse_rules(conn))


@bp.post("/parse/run")
def parse_run():
    """선택한 원본 로그(rawLogIds) 또는 파싱 실패 전체를 다시 파싱. category 로 파싱 규칙 범위를 좁힐 수 있다."""
    body = request.get_json(silent=True) or {}
    ids = body.get("rawLogIds")
    if ids is not None and not (isinstance(ids, list) and all(isinstance(i, int) for i in ids)):
        raise ApiError.bad_request("rawLogIds 는 숫자 목록입니다.")
    with db.transaction() as conn:
        return jsonify(parser.reparse(conn, ids, body.get("category") or None))


# ───────────── 4. 로그 분석 · 위험 등급 (No 86–116) ─────────────

@bp.get("/analysis/classify")
def analysis_classify():
    with db.transaction() as conn:
        return jsonify(analysis.classify(conn, *_dates()))


@bp.get("/analysis/severity")
def analysis_severity():
    with db.transaction() as conn:
        return jsonify(analysis.severity_counts(conn, *_dates()))


@bp.get("/analysis/results")
def analysis_results():
    start, end = _dates()
    with db.transaction() as conn:
        return jsonify(analysis.results(conn, start, end, log_type=request.args.get("logTypeCode") or None,
                                        severity=request.args.get("severity") or None,
                                        page=_int_arg("page", 0), size=_int_arg("size", 50)))


@bp.get("/analysis/threats/<int:threat_id>")
def analysis_threat(threat_id):
    with db.transaction() as conn:
        return jsonify(analysis.threat_analysis(conn, threat_id))


@bp.get("/analysis/threats/<int:threat_id>/related")
def analysis_related(threat_id):
    with db.transaction() as conn:
        return jsonify(analysis.related(conn, threat_id, request.args.get("by", "ip"),
                                        page=_int_arg("page", 0), size=_int_arg("size", 50)))


@bp.post("/analysis/threats/<int:threat_id>/summary")
def analysis_summary(threat_id):
    with db.transaction() as conn:
        return jsonify(analysis.summarize(conn, threat_id))


@bp.get("/overrides")
def override_list():
    with db.transaction() as conn:
        return jsonify(analysis.list_overrides(conn, status=request.args.get("status") or None,
                                               threat_id=_int_arg("threatId"),
                                               page=_int_arg("page", 0), size=_int_arg("size", 50)))


@bp.post("/overrides")
def override_create():
    body = _body()
    threat_id = body.get("threatId")
    if not isinstance(threat_id, int):
        raise ApiError.bad_request("대상 위협 이벤트를 선택하세요.")
    with db.transaction() as conn:
        return jsonify(analysis.request_override(conn, threat_id, body.get("toSeverity"), body.get("reason"))), 201


@bp.post("/overrides/<int:override_id>/approve")
@roles(*ADMIN)
def override_approve(override_id):
    body = request.get_json(silent=True) or {}
    with db.transaction() as conn:
        return jsonify(analysis.process_override(conn, override_id, True, body.get("comment")))


@bp.post("/overrides/<int:override_id>/reject")
@roles(*ADMIN)
def override_reject(override_id):
    body = request.get_json(silent=True) or {}
    with db.transaction() as conn:
        return jsonify(analysis.process_override(conn, override_id, False, body.get("comment")))


# ───────────── 6. 대시보드 (No 153–186) ─────────────

@bp.get("/dashboard")
def dashboard_view():
    with db.transaction() as conn:
        return jsonify(dashboard.dashboard(conn, request.args.get("period") or None))


@bp.get("/preferences")
def pref_get():
    with db.transaction() as conn:
        return jsonify(dashboard.get_pref(conn, g.user["user_id"]))


@bp.put("/preferences")
@self_service
def pref_save():
    body = _body()
    with db.transaction() as conn:
        return jsonify(dashboard.save_pref(conn, g.user["user_id"], body))


# ───────────── 7. 보고서 (No 187–212) ─────────────

@bp.get("/reports")
def report_list():
    with db.transaction() as conn:
        return jsonify(reports.history(conn, _int_arg("page", 0), _int_arg("size", 50)))


@bp.post("/reports")
def report_create():
    body = _body()
    with db.transaction() as conn:
        return jsonify(reports.create(conn, current_app.config["STORAGE_DIR"], body)), 201


@bp.get("/reports/<int:report_id>/download")
def report_download(report_id):
    with db.transaction() as conn:
        path, name, mime = reports.file_for_download(conn, current_app.config["STORAGE_DIR"], report_id)
    return send_file(path, mimetype=mime, as_attachment=True, download_name=name)


# ───────────── 8. 시스템 설정 (No 213–238) ─────────────

@bp.get("/settings")
def setting_list():
    with db.transaction() as conn:
        return jsonify(settings.list_settings(conn))


@bp.put("/settings")
@roles(*ADMIN)
def setting_update():
    body = _body()
    with db.transaction() as conn:
        return jsonify(settings.update_settings(conn, body))


@bp.get("/settings/storage")
def setting_storage():
    with db.transaction() as conn:
        return jsonify(settings.storage(conn, current_app.config["STORAGE_QUOTA_GB"]))


@bp.post("/settings/storage/purge")
@roles(*ADMIN)
def setting_purge():
    """보관 기간이 지난 로그 파티션을 지금 삭제 (정해진 시각을 기다리지 않음)."""
    with db.transaction() as conn:
        maintenance.ensure_partitions(conn)
        dropped = maintenance.purge(conn)
    return jsonify(dropped=dropped)


@bp.delete("/settings/storage/months/<month>")
@roles(*ADMIN)
def setting_drop_month(month):
    """수집 로그 사용자 수동 삭제 (시트1 LG_01_06): 지난 달의 월 파티션을 통째로 삭제."""
    with db.transaction() as conn:
        return jsonify(maintenance.drop_month(conn, month))


@bp.get("/settings/alert-policies")
def policy_list():
    with db.transaction() as conn:
        return jsonify(settings.alert_policies(conn))


@bp.put("/settings/alert-policies/<severity>")
@roles(*ADMIN)
def policy_update(severity):
    body = _body()
    with db.transaction() as conn:
        return jsonify(settings.update_alert_policy(conn, severity, body))


@bp.get("/settings/system")
def system_info():
    with db.transaction() as conn:
        return jsonify(settings.system_info(conn))


@bp.get("/settings/audit-logs")
def audit_log_list():
    start, end = _dates()
    with db.transaction() as conn:
        return jsonify(settings.audit_logs(conn, start, end, menu=request.args.get("menu") or None,
                                           action=request.args.get("action") or None, user_id=_int_arg("userId"),
                                           page=_int_arg("page", 0), size=_int_arg("size", 50)))


@bp.get("/settings/audit-menus")
def audit_menu_list():
    with db.transaction() as conn:
        return jsonify(settings.audit_menus(conn))


@bp.get("/settings/login-history")
def login_history_list():
    start, end = _dates()
    with db.transaction() as conn:
        return jsonify(settings.login_history(conn, start, end, result=request.args.get("result") or None,
                                              login_id=request.args.get("loginId") or None,
                                              page=_int_arg("page", 0), size=_int_arg("size", 50)))


def _dates():
    """?from=YYYY-MM-DD&to=YYYY-MM-DD (KST, 종료일 포함)."""
    start, end = parse_date(request.args.get("from"), "시작일"), parse_date(request.args.get("to"), "종료일")
    if start and end and start > end:
        raise ApiError.bad_request("시작일이 종료일보다 늦습니다.")
    return start, end


def _int_form(name):
    v = request.form.get(name)
    if v in (None, ""):
        return None
    try:
        return int(v)
    except ValueError:
        raise ApiError.bad_request(f"{name} 값은 숫자여야 합니다.") from None


# ───────────── 오류 응답 ─────────────

@bp.errorhandler(ApiError)
def handle_api_error(e):
    return jsonify(message=e.message), e.status


@bp.errorhandler(Exception)
def handle_unexpected(e):
    if isinstance(e, HTTPException):
        if e.code == 413:
            return jsonify(message=f"파일이 너무 큽니다. {current_app.config['UPLOAD_MAX_MB']}MB 이하로 올리십시오."), 413
        return jsonify(message=e.description or e.name), e.code
    if isinstance(e, (PoolTimeout, psycopg.OperationalError)):
        current_app.logger.error("DB 연결 실패: %s", e)
        return jsonify(message="데이터베이스에 연결할 수 없습니다. PostgreSQL 실행 여부와 "
                               "환경변수 DB_PASSWORD(siem 계정 비밀번호)를 확인하십시오."), 503
    current_app.logger.exception("API 처리 중 오류")
    return jsonify(message="서버 오류가 발생했습니다."), 500
