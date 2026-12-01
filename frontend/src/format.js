// 화면 표시용 라벨 · 색상 클래스

export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

const SEVERITY_LABEL = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low', INFO: 'Info' };
const SEVERITY_CLASS = { CRITICAL: 'crit', HIGH: 'high', MEDIUM: 'med', LOW: 'low', INFO: 'info' };

export const severityLabel = (s) => SEVERITY_LABEL[s] ?? s;
export const severityClass = (s) => SEVERITY_CLASS[s] ?? 'info';

export const ALERT_STATUS = {
  NEW: { label: '미확인', cls: 'st-new', next: 'ACK', nextLabel: '확인' },
  ACK: { label: '확인', cls: 'st-ack', next: 'RESOLVED', nextLabel: '처리 완료' },
  RESOLVED: { label: '처리 완료', cls: 'st-done', next: null, nextLabel: null },
};

export const METHOD_LABEL = { CONDITION: '조건 기반', THRESHOLD: '반복 행위' };

// detection_rule.group_by (명세서: SOURCE_IP/USER_ACCOUNT/TARGET)
export const GROUP_BY_OPTIONS = [
  { value: 'SOURCE_IP', label: '출발지 IP' },
  { value: 'USER_ACCOUNT', label: '사용자 계정' },
  { value: 'TARGET', label: '수집 대상' },
];

// 조건 필드 = normalized_event 컬럼명 또는 extra.<키>
export const CONDITION_FIELDS = [
  { value: 'event_type_code', label: '이벤트 유형' },
  { value: 'host_name', label: '호스트명' },
  { value: 'source_ip', label: '출발지 IP' },
  { value: 'dest_ip', label: '목적지 IP' },
  { value: 'dest_port', label: '목적지 포트' },
  { value: 'user_account', label: '사용자 계정' },
  { value: 'event_time', label: '발생 시각(KST 시)' },
  { value: 'extra.', label: '추가 필드(extra.키)' },
];

export const CONDITION_OPS = [
  { value: 'eq', label: '같음 (=)' },
  { value: 'ne', label: '다름 (≠)' },
  { value: 'in', label: '목록 중 하나 (쉼표 구분)' },
  { value: 'contains', label: '포함' },
  { value: 'regex', label: '정규식' },
  { value: 'between', label: '범위 안 (a-b)' },
  { value: 'not_between', label: '범위 밖 (a-b)' },
];

// event_time 전용
export const HOUR_OPS = [
  { value: 'hour_between', label: '시각 범위 안 (9-18)' },
  { value: 'hour_not_between', label: '시각 범위 밖 (9-18)' },
];

const pad = (n) => String(n).padStart(2, '0');

/** "2026-11-23T14:31:02" → "11-23 14:31:02" (오늘이면 시각만) */
export function formatTime(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const time = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  const today = new Date();
  const sameDay =
    d.getFullYear() === today.getFullYear() && d.getMonth() === today.getMonth() && d.getDate() === today.getDate();
  return sameDay ? time : `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${time}`;
}

export function todayIso() {
  const d = new Date();
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

/** 전체 일시 "2026-11-23 14:31:02" (브라우저 시간대 = KST) */
export function formatDateTime(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function formatBytes(n) {
  if (n == null) return '-';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
}

export const ROLE_LABEL = { ADMIN: '관리자', ANALYST: '분석가', VIEWER: '조회 전용' };

export const COLLECT_METHODS = [
  { value: 'SYSLOG', label: 'Syslog 수신' },
  { value: 'REST_API', label: 'REST API 수집' },
  { value: 'FILE_UPLOAD', label: '파일 업로드' },
];

// collect_job.status
export const JOB_STATUS = {
  RUNNING: { label: '수집 중', cls: 'low' },
  SUCCESS: { label: '성공', cls: 'ok' },
  PARTIAL: { label: '일부 실패', cls: 'med' },
  FAIL: { label: '실패', cls: 'crit' },
};

// raw_log.parse_status
export const PARSE_STATUS = {
  PENDING: { label: '파싱 대기', cls: 'info' },
  SUCCESS: { label: '성공', cls: 'ok' },
  FAIL: { label: '실패', cls: 'crit' },
};

// severity_override.status
export const OVERRIDE_STATUS = {
  PENDING: { label: '대기', cls: 'med' },
  APPROVED: { label: '승인', cls: 'ok' },
  REJECTED: { label: '반려', cls: 'info' },
};

// login_history.result
export const LOGIN_RESULT = {
  SUCCESS: { label: '성공', cls: 'ok' },
  FAIL: { label: '실패', cls: 'crit' },
  LOCKED: { label: '잠김', cls: 'high' },
  LOGOUT: { label: '로그아웃', cls: 'info' },
  EXPIRED: { label: '세션 만료', cls: 'info' },
};

export const AUDIT_ACTION = {
  CREATE: '등록', UPDATE: '수정', DELETE: '삭제', APPROVE: '승인', REJECT: '반려', LOCK: '잠금',
  PASSWORD_CHANGE: '비밀번호 변경',
};

export const SERVICE_STATUS = {
  UP: { label: '정상', cls: 'ok' },
  DEGRADED: { label: '일부 장애', cls: 'med' },
  DOWN: { label: '중지', cls: 'crit' },
};

/** 'YYYY-MM-DD' 를 n일 이동 */
export function shiftDate(isoDate, days) {
  const d = new Date(`${isoDate}T00:00:00`);
  d.setDate(d.getDate() + days);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}
