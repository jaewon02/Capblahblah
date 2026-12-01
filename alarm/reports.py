"""보고서 관리 (WBS 3.11 · No 187–212).

기능-테이블 매핑 '생성 · 이력 · 다운로드': C report / R stat_event_hourly · threat_event · report

보고서 항목 (report.items)
  보안 현황 보고서   EVENT_STATS(기간별 보안 이벤트 통계) · TARGET_LOG_STATS(수집 대상별 로그 통계)
  위협 분석 보고서   SEVERITY_STATS(등급별 위협 발생 현황) · ATTACK_TYPE_STATS(공격 유형별 발생 통계) · TOP_IP(공격 빈도 상위 IP)
파일은 STORAGE_DIR/reports/YYYY/MM/ 에 저장하고 재다운로드는 저장된 파일을 그대로 준다 (No 212).
"""
import calendar
import csv
import io
import logging
from datetime import timedelta
from pathlib import Path

from . import db, stats
from .common import (
    KST, SEVERITIES, ApiError, current_user_id, iso, kst_day_start, now_utc, page_result, paging, parse_date,
)

log = logging.getLogger(__name__)

KINDS = {"SECURITY_STATUS": "보안 현황 보고서", "THREAT_ANALYSIS": "위협 분석 보고서"}
PERIOD_TYPES = {"DAILY": "일간", "WEEKLY": "주간", "MONTHLY": "월간"}
FORMATS = ("PDF", "CSV")
ITEMS = {
    "EVENT_STATS": "기간별 보안 이벤트 통계",
    "TARGET_LOG_STATS": "수집 대상별 로그 통계",
    "SEVERITY_STATS": "등급별 위협 발생 현황",
    "ATTACK_TYPE_STATS": "공격 유형별 발생 통계",
    "TOP_IP": "공격 빈도 상위 IP",
}
DEFAULT_ITEMS = {"SECURITY_STATUS": ["EVENT_STATS", "TARGET_LOG_STATS"],
                 "THREAT_ANALYSIS": ["SEVERITY_STATS", "ATTACK_TYPE_STATS", "TOP_IP"]}


def period_range(period_type, start):
    """기간 단위와 시작일로 종료일 계산 (일간 = 하루, 주간 = 7일, 월간 = 그 달 전체)."""
    if period_type == "DAILY":
        return start, start
    if period_type == "WEEKLY":
        return start, start + timedelta(days=6)
    first = start.replace(day=1)
    return first, first.replace(day=calendar.monthrange(first.year, first.month)[1])


# ───────────── 생성 (No 200–207) ─────────────

def create(conn, storage_dir, req):
    if not isinstance(req, dict):
        raise ApiError.bad_request("입력값을 확인하세요.")
    kind = req.get("reportKind")
    if kind not in KINDS:
        raise ApiError.bad_request("보고서 종류를 선택하세요.")
    period_type = req.get("periodType")
    if period_type not in PERIOD_TYPES:
        raise ApiError.bad_request("기간 단위(일간 · 주간 · 월간)를 선택하세요.")
    start = parse_date(req.get("startDate"), "시작일")
    if start is None:
        raise ApiError.bad_request("시작일을 입력하세요.")
    fmt = req.get("fileFormat")
    if fmt not in FORMATS:
        raise ApiError.bad_request("파일 형식(PDF · CSV)을 선택하세요.")
    items = req.get("items") or DEFAULT_ITEMS[kind]
    if not isinstance(items, list) or not items or any(i not in ITEMS for i in items):
        raise ApiError.bad_request("보고서 항목을 하나 이상 선택하세요.")
    items = [i for i in ITEMS if i in items]  # 정해진 순서로
    start, end = period_range(period_type, start)

    report_id = conn.execute(
        """
        INSERT INTO report (report_kind, period_type, start_date, end_date, items, file_format, status, created_by)
        VALUES (%s, %s, %s, %s, %s, %s, 'RUNNING', %s) RETURNING report_id
        """, (kind, period_type, start, end, db.jsonb(items), fmt, current_user_id())).fetchone()["report_id"]

    rel = Path("reports") / f"{start:%Y/%m}" / (
        f"{kind.lower()}_{period_type.lower()}_{start:%Y%m%d}_{end:%Y%m%d}_{report_id}.{fmt.lower()}")
    try:
        data = collect(conn, items, start, end)
        content = to_csv(kind, period_type, start, end, items, data) if fmt == "CSV" else \
            to_pdf(kind, period_type, start, end, items, data)
        path = Path(storage_dir) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    except Exception:  # noqa: BLE001 — 실패도 이력에 남긴다
        log.exception("보고서 생성 실패 #%s", report_id)
        conn.execute("UPDATE report SET status = 'FAIL' WHERE report_id = %s", (report_id,))
        return get(conn, report_id)
    conn.execute("UPDATE report SET status = 'DONE', file_path = %s, file_size = %s WHERE report_id = %s",
                 (rel.as_posix(), len(content), report_id))
    return get(conn, report_id)


# ───────────── 통계 수집 ─────────────

def collect(conn, items, start, end):
    """보고서에 넣을 통계. 기간은 KST 날짜(종료일 당일 포함)."""
    t0, t1 = kst_day_start(start), kst_day_start(end + timedelta(days=1))
    data = {}
    if "EVENT_STATS" in items:
        by_sev = stats.counts(conn, t0, t1, [("sev", "s.severity", "coalesce(e.severity, 'NONE')")])
        daily = stats.counts(conn, t0, t1, [("d", "date_trunc('day', s.bucket_hour AT TIME ZONE 'Asia/Seoul')",
                                             "date_trunc('day', e.event_time AT TIME ZONE 'Asia/Seoul')")])
        days = [(start + timedelta(days=i)) for i in range((end - start).days + 1)]
        data["EVENT_STATS"] = {
            "total": sum(by_sev.values()),
            "bySeverity": [(s, by_sev.get((s,), 0)) for s in SEVERITIES] + [("미부여", by_sev.get(("NONE",), 0))],
            "daily": [(d.isoformat(), sum(v for k, v in daily.items() if k[0] and k[0].date() == d)) for d in days],
        }
    if "TARGET_LOG_STATS" in items:
        rows = conn.execute(
            """
            SELECT t.name, count(*) AS cnt, count(*) FILTER (WHERE r.parse_status = 'FAIL') AS fail
              FROM raw_log r JOIN collect_target t ON t.target_id = r.target_id
             WHERE r.received_at >= %s AND r.received_at < %s GROUP BY t.name ORDER BY cnt DESC
            """, (t0, t1)).fetchall()
        data["TARGET_LOG_STATS"] = [(r["name"], r["cnt"], r["fail"]) for r in rows]
    if "SEVERITY_STATS" in items:
        rows = {r["severity"]: r for r in conn.execute(
            """
            SELECT t.severity, count(*) AS cnt, count(a.alert_id) AS alerts,
                   count(*) FILTER (WHERE a.is_false_positive) AS fp
              FROM threat_event t LEFT JOIN alert a ON a.threat_id = t.threat_id
             WHERE t.detected_at >= %s AND t.detected_at < %s GROUP BY t.severity
            """, (t0, t1)).fetchall()}
        data["SEVERITY_STATS"] = [(s, rows[s]["cnt"] if s in rows else 0, rows[s]["alerts"] if s in rows else 0,
                                   rows[s]["fp"] if s in rows else 0) for s in SEVERITIES]
    if "ATTACK_TYPE_STATS" in items:
        counts = stats.counts(conn, t0, t1, [("attack", "et.attack_type", "et.attack_type")],
                              (" AND et.attack_type IS NOT NULL", " AND et.attack_type IS NOT NULL", ()))
        threats = {r["attack_type"]: r["cnt"] for r in conn.execute(
            """
            SELECT coalesce(et.attack_type, r.name) AS attack_type, count(*) AS cnt
              FROM threat_event t JOIN detection_rule r ON r.rule_id = t.rule_id
              LEFT JOIN event_type et ON et.event_type_code = r.event_type_code
             WHERE t.detected_at >= %s AND t.detected_at < %s GROUP BY 1
            """, (t0, t1)).fetchall()}
        names = sorted(set(k[0] for k in counts) | set(threats), key=lambda n: -counts.get((n,), 0))
        data["ATTACK_TYPE_STATS"] = [(n, counts.get((n,), 0), threats.get(n, 0)) for n in names]
    if "TOP_IP" in items:
        rows = conn.execute(
            """
            SELECT host(e.source_ip) AS ip, count(*) AS cnt, string_agg(DISTINCT et.attack_type, ', ') AS attacks,
                   min(e.event_time) AS first_seen, max(e.event_time) AS last_seen,
                   (SELECT count(*) FROM threat_event t WHERE t.source_ip = e.source_ip
                       AND t.detected_at >= %s AND t.detected_at < %s) AS threats
              FROM normalized_event e JOIN event_type et ON et.event_type_code = e.event_type_code
             WHERE e.event_time >= %s AND e.event_time < %s AND et.attack_type IS NOT NULL AND e.source_ip IS NOT NULL
             GROUP BY e.source_ip ORDER BY cnt DESC LIMIT 10
            """, (t0, t1, t0, t1)).fetchall()
        data["TOP_IP"] = [(r["ip"], r["cnt"], r["threats"], r["attacks"],
                           r["first_seen"].astimezone(KST).strftime("%m-%d %H:%M"),
                           r["last_seen"].astimezone(KST).strftime("%m-%d %H:%M")) for r in rows]
    return data


SECTION_HEADERS = {
    "EVENT_STATS": None,  # 두 개 표로 따로 그림
    "TARGET_LOG_STATS": ("수집 대상", "수집 건수", "파싱 실패"),
    "SEVERITY_STATS": ("위험 등급", "위협 이벤트", "경보", "오탐"),
    "ATTACK_TYPE_STATS": ("공격 유형", "공격 이벤트", "위협 탐지"),
    "TOP_IP": ("출발지 IP", "공격 이벤트", "위협 탐지", "공격 유형", "최초", "최근"),
}


def _tables(items, data):
    """항목별 (제목, 머리글, 행) 목록 — CSV · PDF 공통."""
    out = []
    for item in items:
        d = data.get(item)
        if item == "EVENT_STATS":
            out.append((f"{ITEMS[item]} — 위험 등급별 (전체 {d['total']:,}건)", ("위험 등급", "이벤트 건수"),
                        d["bySeverity"]))
            out.append((f"{ITEMS[item]} — 일자별", ("날짜", "이벤트 건수"), d["daily"]))
        else:
            out.append((ITEMS[item], SECTION_HEADERS[item], d))
    return out


def _title(kind, period_type, start, end):
    span = start.isoformat() if start == end else f"{start.isoformat()} ~ {end.isoformat()}"
    return f"{KINDS[kind]} ({PERIOD_TYPES[period_type]} · {span})"


def to_csv(kind, period_type, start, end, items, data):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([_title(kind, period_type, start, end)])
    w.writerow(["생성 일시", now_utc().astimezone(KST).strftime("%Y-%m-%d %H:%M (KST)")])
    for title, header, rows in _tables(items, data):
        w.writerow([])
        w.writerow([title])
        w.writerow(header)
        w.writerows(rows or [["(데이터 없음)"]])
    return buf.getvalue().encode("utf-8-sig")  # 엑셀에서 한글이 깨지지 않도록 BOM


def to_pdf(kind, period_type, start, end, items, data):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.cidfonts import UnicodeCIDFont
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    font = "HYGothic-Medium"  # reportlab 내장 한글 CID 글꼴 (별도 글꼴 파일 불필요)
    if font not in pdfmetrics.getRegisteredFontNames():
        pdfmetrics.registerFont(UnicodeCIDFont(font))
    title_style = ParagraphStyle("t", fontName=font, fontSize=16, leading=22, spaceAfter=4)
    meta_style = ParagraphStyle("m", fontName=font, fontSize=9, textColor=colors.grey, leading=13)
    h_style = ParagraphStyle("h", fontName=font, fontSize=11.5, leading=16, spaceBefore=10, spaceAfter=6)

    story = [Paragraph("경보기 SIEM · " + _title(kind, period_type, start, end), title_style),
             Paragraph(f"생성 일시 {now_utc().astimezone(KST):%Y-%m-%d %H:%M} (KST)", meta_style), Spacer(1, 6 * mm)]
    for title, header, rows in _tables(items, data):
        story.append(Paragraph(title, h_style))
        body = [list(header)] + [[f"{c:,}" if isinstance(c, int) else (c or "-") for c in row] for row in rows]
        if not rows:
            body.append(["(데이터 없음)"] + [""] * (len(header) - 1))
        table = Table(body, repeatRows=1, hAlign="LEFT")
        table.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, -1), font),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1F3A5F")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#B8C1CC")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F2F5F9")]),
            ("ALIGN", (1, 1), (-1, -1), "RIGHT"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(table)
    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                      bottomMargin=16 * mm, title=_title(kind, period_type, start, end), author="경보기 SIEM").build(story)
    return buf.getvalue()


# ───────────── 이력 · 다운로드 (No 208–212) ─────────────

_SELECT = """
    SELECT r.*, u.login_id, u.display_name FROM report r LEFT JOIN admin_user u ON u.user_id = r.created_by
"""


def _item(r):
    return {
        "reportId": r["report_id"],
        "reportKind": r["report_kind"],
        "reportKindName": KINDS.get(r["report_kind"], r["report_kind"]),
        "periodType": r["period_type"],
        "periodTypeName": PERIOD_TYPES.get(r["period_type"], r["period_type"]),
        "startDate": r["start_date"].isoformat(),
        "endDate": r["end_date"].isoformat(),
        "items": r["items"],
        "itemNames": [ITEMS.get(i, i) for i in (r["items"] or [])],
        "fileFormat": r["file_format"],
        "fileName": Path(r["file_path"]).name if r["file_path"] else None,
        "fileSize": r["file_size"],
        "status": r["status"],
        "createdBy": r["created_by"],
        "createdByName": r["display_name"] or r["login_id"],
        "createdAt": iso(r["created_at"]),
    }


def history(conn, page=0, size=50):
    """보고서 생성 목록 (No 210): 생성 일시 · 기간 · 형식, 최신순."""
    page, size = paging(page, size)
    total = conn.execute("SELECT count(*) AS n FROM report").fetchone()["n"]
    rows = conn.execute(f"{_SELECT} ORDER BY r.created_at DESC, r.report_id DESC LIMIT %s OFFSET %s",
                        (size, page * size)).fetchall()
    return page_result([_item(r) for r in rows], total, page, size)


def get(conn, report_id):
    r = conn.execute(f"{_SELECT} WHERE r.report_id = %s", (report_id,)).fetchone()
    if r is None:
        raise ApiError.not_found("보고서")
    return _item(r)


def file_for_download(conn, storage_dir, report_id):
    """(파일 경로, 내려받을 이름, MIME). 생성 완료 전이거나 파일이 없으면 오류."""
    r = conn.execute("SELECT * FROM report WHERE report_id = %s", (report_id,)).fetchone()
    if r is None:
        raise ApiError.not_found("보고서")
    if r["status"] != "DONE" or not r["file_path"]:
        raise ApiError(409, "생성이 완료된 보고서만 내려받을 수 있습니다.")
    root = Path(storage_dir).resolve()
    path = (root / r["file_path"]).resolve()
    if root not in path.parents or not path.is_file():
        raise ApiError(404, "보고서 파일이 저장소에 없습니다. 다시 생성하십시오.")
    mime = "application/pdf" if r["file_format"] == "PDF" else "text/csv"
    return path, path.name, mime
