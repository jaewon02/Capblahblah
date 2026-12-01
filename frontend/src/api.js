// 백엔드 API 호출. 오류 시 서버의 {"message"}를 담은 Error를 던진다.
// 401(로그인 필요 · 세션 만료)이면 'siem:unauthorized' 이벤트를 보내 로그인 화면으로 보낸다.
async function request(method, url, body, { background = false } = {}) {
  const isForm = body instanceof FormData;
  const headers = {};
  if (body !== undefined && !isForm) headers['Content-Type'] = 'application/json';
  // 주기적 새로 고침은 활동으로 보지 않아 미사용 자동 로그아웃(No 16)이 동작하게 한다
  if (background) headers['X-Background'] = '1';
  const res = await fetch(url, {
    method,
    headers,
    credentials: 'same-origin',
    body: body === undefined ? undefined : isForm ? body : JSON.stringify(body),
  });
  if (!res.ok) {
    let message = `요청 실패 (${res.status})`;
    try {
      const data = await res.json();
      if (data.message) message = data.message;
    } catch {
      /* 본문 없음 */
    }
    if (res.status === 401 && !url.startsWith('/api/auth/login')) {
      window.dispatchEvent(new CustomEvent('siem:unauthorized', { detail: message }));
    }
    const err = new Error(message);
    err.status = res.status;
    throw err;
  }
  return res.status === 204 ? null : res.json();
}

function query(params) {
  const q = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '') q.append(k, v);
  });
  const s = q.toString();
  return s ? `?${s}` : '';
}

const get = (url, params = {}, opts) => request('GET', `${url}${query(params)}`, undefined, opts);

export const api = {
  // 1. 로그인 · 인증
  login: (loginId, password) => request('POST', '/api/auth/login', { loginId, password }),
  logout: () => request('POST', '/api/auth/logout'),
  me: (opts) => get('/api/auth/me', {}, opts),
  changePassword: (body) => request('PUT', '/api/auth/password', body),

  // 공통 코드
  logTypes: () => get('/api/codes/log-types'),
  eventTypes: () => get('/api/codes/event-types'),
  targetCodes: () => get('/api/codes/collect-targets'),
  parseCategories: () => get('/api/codes/parse-categories'),

  // 2. 로그 수집 관리
  targets: () => get('/api/collect/targets'),
  createTarget: (body) => request('POST', '/api/collect/targets', body),
  updateTarget: (id, body) => request('PUT', `/api/collect/targets/${id}`, body),
  deleteTarget: (id) => request('DELETE', `/api/collect/targets/${id}`),
  runTarget: (id) => request('POST', `/api/collect/targets/${id}/run`),
  upload: (form) => request('POST', '/api/collect/upload', form),
  collectStats: (params) => get('/api/collect/stats', params),
  collectJobs: (params) => get('/api/collect/jobs', params),

  // 3. 로그 조회 · 파싱
  rawLogs: (params) => get('/api/logs/raw', params),
  rawLog: (id) => get(`/api/logs/raw/${id}`),
  events: (params) => get('/api/logs/events', params),
  event: (id) => get(`/api/logs/events/${id}`),
  parseSummary: (params) => get('/api/parse/summary', params),
  parseResults: (params) => get('/api/parse/results', params),
  parseRules: () => get('/api/parse/rules'),
  runParse: (body) => request('POST', '/api/parse/run', body),

  // 4. 로그 분석 · 위험 등급
  classify: (params) => get('/api/analysis/classify', params),
  severityCounts: (params) => get('/api/analysis/severity', params),
  analysisResults: (params) => get('/api/analysis/results', params),
  threatAnalysis: (id) => get(`/api/analysis/threats/${id}`),
  related: (id, params) => get(`/api/analysis/threats/${id}/related`, params),
  summarize: (id) => request('POST', `/api/analysis/threats/${id}/summary`),
  overrides: (params) => get('/api/overrides', params),
  requestOverride: (body) => request('POST', '/api/overrides', body),
  approveOverride: (id, comment) => request('POST', `/api/overrides/${id}/approve`, { comment }),
  rejectOverride: (id, comment) => request('POST', `/api/overrides/${id}/reject`, { comment }),

  // 5. 탐지 규칙 · 결과 · 경보
  rules: () => get('/api/rules'),
  createRule: (body) => request('POST', '/api/rules', body),
  updateRule: (id, body) => request('PUT', `/api/rules/${id}`, body),
  setRuleActive: (id, active) => request('PATCH', `/api/rules/${id}/active`, { active }),
  deleteRule: (id) => request('DELETE', `/api/rules/${id}`),
  threats: (params = {}) => get('/api/threats', params),
  threat: (id) => get(`/api/threats/${id}`),
  alerts: (params = {}) => get('/api/alerts', params),
  alertSummary: (params = {}, opts) => get('/api/alerts/summary', params, opts),
  changeAlertStatus: (id, status) => request('PATCH', `/api/alerts/${id}/status`, { status }),
  setFalsePositive: (id, falsePositive, comment) =>
    request('PATCH', `/api/alerts/${id}/false-positive`, { falsePositive, comment }),

  // 6. 대시보드 · 화면 설정
  dashboard: (period, opts) => get('/api/dashboard', { period }, opts),
  preferences: () => get('/api/preferences'),
  savePreferences: (body) => request('PUT', '/api/preferences', body),

  // 7. 보고서
  reports: (params) => get('/api/reports', params),
  createReport: (body) => request('POST', '/api/reports', body),
  reportDownloadUrl: (id) => `/api/reports/${id}/download`,

  // 8. 시스템 설정
  settings: () => get('/api/settings'),
  saveSettings: (values) => request('PUT', '/api/settings', values),
  storage: () => get('/api/settings/storage'),
  purgeNow: () => request('POST', '/api/settings/storage/purge'),
  dropMonth: (month) => request('DELETE', `/api/settings/storage/months/${month}`),
  alertPolicies: () => get('/api/settings/alert-policies'),
  saveAlertPolicy: (severity, body) => request('PUT', `/api/settings/alert-policies/${severity}`, body),
  systemInfo: () => get('/api/settings/system'),
  auditLogs: (params) => get('/api/settings/audit-logs', params),
  auditMenus: () => get('/api/settings/audit-menus'),
  loginHistory: (params) => get('/api/settings/login-history', params),
};

/** 파일 내려받기: 오류(JSON 메시지)는 Error 로, 성공은 브라우저 저장 */
export async function download(url) {
  const res = await fetch(url, { credentials: 'same-origin' });
  if (!res.ok) {
    let message = `내려받기 실패 (${res.status})`;
    try {
      message = (await res.json()).message || message;
    } catch {
      /* 본문 없음 */
    }
    throw new Error(message);
  }
  const blob = await res.blob();
  const name = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(res.headers.get('Content-Disposition') || '')?.[1];
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name ? decodeURIComponent(name) : 'report';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
