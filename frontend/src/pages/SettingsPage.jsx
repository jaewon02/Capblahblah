import { Fragment, useCallback, useEffect, useState } from 'react';
import { api } from '../api.js';
import { useAuth, usePermissions } from '../auth.jsx';
import {
  Badge, Bars, DateRange, ErrorBox, Notice, PageHead, Pager, SelectField, SeverityBadge, Stat, Tabs,
} from '../components/common.jsx';
import {
  AUDIT_ACTION, LOGIN_RESULT, SERVICE_STATUS, SEVERITIES, formatBytes, formatDateTime, severityLabel,
} from '../format.js';

const TABS = [
  { key: 'display', label: '화면 설정' },
  { key: 'logs', label: '로그 관리' },
  { key: 'alerts', label: '경보 설정' },
  { key: 'auth', label: '인증 정책' },
  { key: 'system', label: '시스템 정보' },
  { key: 'audit', label: '관리자 작업 이력' },
  { key: 'logins', label: '로그인 이력' },
];

/** 시스템 설정 (No 213–238) */
export default function SettingsPage() {
  const [tab, setTab] = useState('display');
  return (
    <>
      <PageHead title="시스템 설정" sub="화면 · 로그 보관 · 경보 기준 · 인증 정책 · 시스템 상태 · 관리자 이력" />
      <Tabs items={TABS} value={tab} onChange={setTab} label="시스템 설정 탭" />
      {tab === 'display' && <DisplayTab />}
      {tab === 'logs' && <LogsTab />}
      {tab === 'alerts' && <AlertsTab />}
      {tab === 'auth' && (
        <SettingsForm title="인증 정책" keys={['auth.session_idle_min', 'auth.lock_fail_count', 'auth.lock_minutes', 'auth.password_min_length']} />
      )}
      {tab === 'system' && <SystemTab />}
      {tab === 'audit' && <AuditTab />}
      {tab === 'logins' && <LoginsTab />}
    </>
  );
}

// ───────────── 화면 설정 (No 214–218) — 사용자별 ─────────────

const COLUMNS = [
  { key: 'source_ip', label: '출발지 IP (정규화 이벤트 목록)' },
  { key: 'user_account', label: '사용자 계정 (정규화 이벤트 목록)' },
  { key: 'raw_preview', label: '원문 미리보기 (원본 로그 목록)' },
];

function DisplayTab() {
  const { prefs, savePrefs } = useAuth();
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);
  if (!prefs) return null;
  const save = async (patch, msg) => {
    setError(null);
    try {
      await savePrefs(patch);
      setNotice(msg);
    } catch (e) {
      setError(e.message);
    }
  };
  return (
    <div className="grid">
      <div className="card stack">
        <h2 style={{ margin: 0 }}>테마</h2>
        <div className="row" role="radiogroup" aria-label="테마">
          {[['DARK', '다크 모드'], ['LIGHT', '라이트 모드']].map(([v, label]) => (
            <button key={v} type="button" role="radio" aria-checked={prefs.theme === v}
              className={`chip ${prefs.theme === v ? 'on' : ''}`} onClick={() => save({ theme: v }, `${label}로 바꿨습니다.`)}>{label}</button>
          ))}
        </div>
        <div className="hint">선택한 테마는 내 계정에 저장되어 다음 로그인에도 적용됩니다.</div>
      </div>
      <div className="card stack">
        <h2 style={{ margin: 0 }}>목록 표시 항목</h2>
        {COLUMNS.map((c) => (
          <label key={c.key} className="check">
            <input type="checkbox" checked={prefs.listColumns[c.key] !== false}
              onChange={(e) => save({ listColumns: { [c.key]: e.target.checked } }, '표시 항목을 저장했습니다.')} />
            {c.label}
          </label>
        ))}
        <div className="hint">대시보드 위젯 표시 · 숨김은 대시보드의 ‘화면 구성’에서 바꿉니다.</div>
      </div>
      <div className="stack" style={{ gridColumn: '1 / -1' }}>
        <ErrorBox error={error} />
        <Notice message={notice} />
      </div>
    </div>
  );
}

// ───────────── 설정값 편집 (system_setting) ─────────────

const SETTING_META = {
  'log.retention_days': { label: '원본 로그 보관 기간', unit: '일', type: 'number' },
  'log.purge_time': { label: '보관 기간 경과 로그 삭제 시각 (KST)', type: 'time' },
  'auth.session_idle_min': { label: '미사용 시 자동 로그아웃', unit: '분', type: 'number' },
  'auth.lock_fail_count': { label: '로그인 연속 실패 허용 횟수', unit: '회', type: 'number' },
  'auth.lock_minutes': { label: '로그인 제한 시간', unit: '분', type: 'number' },
  'auth.password_min_length': { label: '비밀번호 최소 길이', unit: '자', type: 'number' },
  'detect.default_window_sec': { label: '기본 탐지 시간 창 (규칙 등록 기본값)', unit: '초', type: 'number' },
  'detect.default_threshold': { label: '기본 탐지 임계 횟수 (규칙 등록 기본값)', unit: '회', type: 'number' },
};

function SettingsForm({ title, keys, onSaved }) {
  const { isAdmin } = usePermissions();
  const [rows, setRows] = useState([]);
  const [values, setValues] = useState({});
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);

  const load = useCallback(() => {
    api.settings().then((all) => {
      const mine = all.filter((s) => keys.includes(s.key));
      setRows(mine);
      setValues(Object.fromEntries(mine.map((s) => [s.key, String(s.value)])));
    }).catch((e) => setError(e.message));
  }, [keys.join()]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(load, [load]);

  const save = async (e) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    const changed = Object.fromEntries(rows.filter((s) => String(s.value) !== values[s.key]).map((s) => [
      s.key, SETTING_META[s.key]?.type === 'number' ? Number(values[s.key]) : values[s.key],
    ]));
    if (!Object.keys(changed).length) return setNotice('바뀐 값이 없습니다.');
    try {
      await api.saveSettings(changed);
      setNotice('저장했습니다. 변경 내역은 관리자 작업 이력에 기록됩니다.');
      load();
      onSaved?.();
    } catch (err) {
      setError(err.message);
    }
    return undefined;
  };

  return (
    <form className="card stack" onSubmit={save} style={{ maxWidth: 640 }}>
      <h2 style={{ margin: 0 }}>{title}</h2>
      <ErrorBox error={error} />
      <Notice message={notice} />
      {rows.map((s) => {
        const meta = SETTING_META[s.key] || { label: s.key, type: 'text' };
        return (
          <div key={s.key} className="field">
            <label htmlFor={`set-${s.key}`}>{meta.label} <span className="hint mono">{s.key}</span></label>
            <div className="row" style={{ alignItems: 'center', flexWrap: 'nowrap' }}>
              <input id={`set-${s.key}`} type={meta.type} disabled={!isAdmin} style={{ maxWidth: 200 }}
                value={(values[s.key] ?? '').replace(/^"|"$/g, '')}
                onChange={(e) => setValues({ ...values, [s.key]: e.target.value })} />
              {meta.unit && <span className="muted">{meta.unit}</span>}
            </div>
            <span className="hint">{s.description}{s.updatedAt ? ` · 최근 변경 ${formatDateTime(s.updatedAt)}${s.updatedBy ? ` (${s.updatedBy})` : ''}` : ''}</span>
          </div>
        );
      })}
      {isAdmin ? <div className="actions"><button type="submit" className="btn pri">저장</button></div>
        : <div className="hint">설정 변경은 관리자만 할 수 있습니다.</div>}
    </form>
  );
}

// ───────────── 로그 관리: 보관 정책 · 저장 현황 (No 219–223) ─────────────

function LogsTab() {
  const { isAdmin } = usePermissions();
  const [storage, setStorage] = useState(null);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);
  const load = useCallback(() => {
    api.storage().then(setStorage).catch((e) => setError(e.message));
  }, []);
  useEffect(load, [load]);

  const purge = async () => {
    if (!window.confirm('보관 기간이 지난 로그 파티션을 지금 삭제할까요?\n삭제한 로그는 되돌릴 수 없습니다.')) return;
    try {
      const r = await api.purgeNow();
      setNotice(r.dropped.length ? `삭제한 파티션: ${r.dropped.join(', ')}` : '보관 기간이 지난 파티션이 없습니다.');
      load();
    } catch (e) {
      setError(e.message);
    }
  };

  // 사용자 수동 삭제 (시트1 LG_01_06): 지난 달을 월 단위로 삭제
  const dropMonth = async (month) => {
    if (!window.confirm(`${month.replace('_', '-')} 의 원본 로그 · 파싱 결과 · 정규화 이벤트를 모두 삭제할까요?\n삭제한 로그는 되돌릴 수 없고, 삭제 내역은 관리자 작업 이력에 기록됩니다.`)) return;
    setError(null);
    try {
      const r = await api.dropMonth(month);
      setNotice(`${month.replace('_', '-')} 로그 삭제: ${Object.entries(r.rows).map(([k, v]) => `${k} ${v.toLocaleString()}건`).join(', ')}`);
      load();
    } catch (e) {
      setError(e.message);
    }
  };

  const thisMonth = new Date().toISOString().slice(0, 7).replace('-', '_');
  const expired = storage?.partitions.filter((p) => p.expired).length ?? 0;
  return (
    <div className="stack" style={{ gap: 16 }}>
      <SettingsForm title="로그 보관 정책" keys={['log.retention_days', 'log.purge_time']} onSaved={load} />
      <ErrorBox error={error} />
      <Notice message={notice} />
      {storage && (
        <>
          <div className="stats">
            <Stat label="DB 사용량" value={formatBytes(storage.databaseBytes)} />
            <Stat label="할당 용량" value={formatBytes(storage.quotaBytes)} />
            <Stat label="잔여 용량" value={formatBytes(storage.remainingBytes)} />
            <Stat label="사용률" value={`${((storage.usedRatio ?? 0) * 100).toFixed(1)}%`} />
          </div>
          <div className="card">
            <h2>로그 테이블별 사용량</h2>
            <Bars items={storage.tables.map((t) => ({ label: t.table, value: t.bytes }))} format={formatBytes} />
          </div>
          <div className="card flush">
            <div className="card-head" style={{ padding: '12px 20px 0' }}>
              <h2>월 파티션 <span className="muted" style={{ fontWeight: 400 }}>보관 기간 경과 {expired}개</span></h2>
              {isAdmin && <button type="button" className="btn sm danger" onClick={purge}>지금 정리</button>}
            </div>
            <div className="scroll">
              <table>
                <thead><tr><th>파티션</th><th>기간 (UTC)</th><th className="num">추정 행 수</th><th className="num">크기</th><th>상태</th><th><span className="sr-only">삭제</span></th></tr></thead>
                <tbody>
                  {storage.partitions.map((p) => (
                    <tr key={p.name}>
                      <td className="mono">{p.name}</td>
                      <td className="mono">{p.from?.slice(0, 10)} ~ {p.to?.slice(0, 10)}</td>
                      <td className="num">{p.estimatedRows.toLocaleString()}</td>
                      <td className="num">{formatBytes(p.bytes)}</td>
                      <td>{p.expired ? <Badge cls="med">삭제 대상</Badge> : <Badge cls="ok">보관</Badge>}</td>
                      <td>
                        {/* 월 단위 수동 삭제 버튼은 원본 로그 파티션 행에만 (세 테이블의 같은 달을 함께 삭제) */}
                        {isAdmin && p.table === 'raw_log' && p.name.slice(-7) < thisMonth && (
                          <button type="button" className="btn sm danger" onClick={() => dropMonth(p.name.slice(-7))}>이 달 로그 삭제</button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

// ───────────── 경보 설정 (No 224–228) ─────────────

const MODES = [
  { value: 'IMMEDIATE', label: '즉시 생성' },
  { value: 'THRESHOLD', label: '누적 시 생성' },
  { value: 'NONE', label: '생성 안 함' },
];

function AlertsTab() {
  const { isAdmin } = usePermissions();
  const [policies, setPolicies] = useState([]);
  const [drafts, setDrafts] = useState({});
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);

  const load = useCallback(() => {
    api.alertPolicies().then((p) => {
      setPolicies(p);
      setDrafts(Object.fromEntries(p.map((x) => [x.severity, {
        alertMode: x.alertMode, thresholdCount: x.thresholdCount ?? 3, thresholdWindowMin: Math.round((x.thresholdWindowSec ?? 3600) / 60),
      }])));
    }).catch((e) => setError(e.message));
  }, []);
  useEffect(load, [load]);

  const save = async (severity) => {
    const d = drafts[severity];
    setError(null);
    setNotice(null);
    try {
      await api.saveAlertPolicy(severity, {
        alertMode: d.alertMode, thresholdCount: Number(d.thresholdCount), thresholdWindowSec: Number(d.thresholdWindowMin) * 60,
      });
      setNotice(`${severityLabel(severity)} 경보 조건을 저장했습니다.`);
      load();
    } catch (e) {
      setError(e.message);
    }
  };

  const setDraft = (s, patch) => setDrafts((d) => ({ ...d, [s]: { ...d[s], ...patch } }));
  return (
    <div className="stack" style={{ gap: 16 }}>
      <div className="card flush">
        <div className="card-head" style={{ padding: '12px 20px 0' }}><h2>위험 등급별 경보 조건</h2></div>
        <ErrorBox error={error} />
        <Notice message={notice} />
        <div className="scroll">
          <table>
            <thead><tr><th>위험 등급</th><th>경보 조건</th><th>누적 기준</th><th>최근 변경</th><th><span className="sr-only">저장</span></th></tr></thead>
            <tbody>
              {SEVERITIES.map((s) => {
                const p = policies.find((x) => x.severity === s);
                const d = drafts[s];
                if (!p || !d) return null;
                return (
                  <tr key={s}>
                    <td><SeverityBadge value={s} /></td>
                    <td style={{ minWidth: 150 }}>
                      <select aria-label={`${s} 경보 조건`} value={d.alertMode} disabled={!isAdmin}
                        onChange={(e) => setDraft(s, { alertMode: e.target.value })}>
                        {MODES.map((m) => <option key={m.value} value={m.value}>{m.label}</option>)}
                      </select>
                    </td>
                    <td>
                      {d.alertMode === 'THRESHOLD' ? (
                        <div className="row" style={{ alignItems: 'center', flexWrap: 'nowrap' }}>
                          <input aria-label="누적 기간(분)" type="number" min={1} style={{ width: 80 }} value={d.thresholdWindowMin}
                            disabled={!isAdmin} onChange={(e) => setDraft(s, { thresholdWindowMin: e.target.value })} />
                          <span className="muted">분 안에</span>
                          <input aria-label="누적 횟수" type="number" min={1} style={{ width: 70 }} value={d.thresholdCount}
                            disabled={!isAdmin} onChange={(e) => setDraft(s, { thresholdCount: e.target.value })} />
                          <span className="muted">건 이상</span>
                        </div>
                      ) : <span className="muted">-</span>}
                    </td>
                    <td className="muted" style={{ fontSize: 12 }}>{p.updatedAt ? `${formatDateTime(p.updatedAt)}${p.updatedBy ? ` · ${p.updatedBy}` : ''}` : '-'}</td>
                    <td>{isAdmin && <button type="button" className="btn sm" onClick={() => save(s)}>저장</button>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
      <SettingsForm title="탐지 임계값 (규칙 등록 기본값)" keys={['detect.default_window_sec', 'detect.default_threshold']} />
    </div>
  );
}

// ───────────── 시스템 정보 (No 229–233) ─────────────

function SystemTab() {
  const [info, setInfo] = useState(null);
  const [error, setError] = useState(null);
  const load = useCallback(() => {
    api.systemInfo().then(setInfo).catch((e) => setError(e.message));
  }, []);
  useEffect(load, [load]);
  if (!info) return <ErrorBox error={error} />;
  return (
    <>
      <div className="stats">
        <Stat label="SIEM 시스템 버전" value={`v${info.version}`} />
        <Stat label="데이터베이스" value={info.databaseVersion} />
        <Stat label="확인 시각" value={formatDateTime(info.checkedAt).slice(11)} />
      </div>
      <div className="card flush">
        <div className="card-head" style={{ padding: '12px 20px 0' }}>
          <h2>서비스 상태</h2>
          <button type="button" className="btn sm" onClick={load}>새로 고침</button>
        </div>
        <div className="scroll">
          <table>
            <thead><tr><th>서비스</th><th>상태</th><th>버전</th><th>메시지</th><th>마지막 응답</th></tr></thead>
            <tbody>
              {info.services.map((s) => (
                <tr key={s.serviceCode}>
                  <td>{s.name} <span className="muted mono" style={{ fontSize: 12 }}>{s.serviceCode}</span></td>
                  <td>
                    <Badge cls={SERVICE_STATUS[s.status]?.cls}>{SERVICE_STATUS[s.status]?.label ?? s.status}</Badge>
                    {s.stale && <div className="hint">{info.heartbeatTimeoutSec}초 넘게 응답 없음</div>}
                  </td>
                  <td className="mono">{s.version}</td>
                  <td className="wrap" style={{ minWidth: 220 }}>{s.message}</td>
                  <td className="mono">{formatDateTime(s.lastHeartbeatAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}

// ───────────── 관리자 작업 이력 (No 235–236) ─────────────

const AUDIT_FILTER = { from: '', to: '', menu: '', action: '' };

function AuditTab() {
  const [menus, setMenus] = useState([]);
  const [input, setInput] = useState(AUDIT_FILTER);
  const [filter, setFilter] = useState(AUDIT_FILTER);
  const [page, setPage] = useState(0);
  const [data, setData] = useState({ content: [], totalElements: 0 });
  const [open, setOpen] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => { api.auditMenus().then(setMenus).catch(() => {}); }, []);
  useEffect(() => {
    api.auditLogs({ ...filter, page, size: 50 }).then(setData).catch((e) => setError(e.message));
  }, [filter, page]);

  return (
    <>
      <form className="row" onSubmit={(e) => { e.preventDefault(); setPage(0); setFilter(input); }} aria-label="관리자 이력 검색">
        <DateRange value={input} onChange={setInput} idPrefix="au" />
        <SelectField id="au-menu" label="메뉴" value={input.menu} width={180} onChange={(v) => setInput({ ...input, menu: v })}
          options={menus.map((m) => ({ value: m, label: m }))} />
        <SelectField id="au-action" label="작업" value={input.action} width={140} onChange={(v) => setInput({ ...input, action: v })}
          options={Object.entries(AUDIT_ACTION).map(([k, v]) => ({ value: k, label: v }))} />
        <button type="submit" className="btn pri">검색</button>
        <button type="button" className="btn" onClick={() => { setInput(AUDIT_FILTER); setFilter(AUDIT_FILTER); setPage(0); }}>초기화</button>
      </form>
      <ErrorBox error={error} />
      <div className="card flush">
        <div className="scroll">
          <table>
            <thead><tr><th>일시</th><th>작업자</th><th>메뉴</th><th>작업</th><th>변경 내용</th><th>IP</th><th><span className="sr-only">상세</span></th></tr></thead>
            <tbody>
              {data.content.length === 0 && <tr><td colSpan={7} className="empty">조건에 맞는 이력이 없습니다.</td></tr>}
              {data.content.map((a) => (
                <Fragment key={a.auditId}>
                  <tr>
                    <td className="mono">{formatDateTime(a.createdAt)}</td>
                    <td>{a.loginId ?? <span className="muted">시스템</span>}</td>
                    <td>{a.menu}</td>
                    <td>{AUDIT_ACTION[a.action] ?? a.action}</td>
                    <td className="wrap" style={{ minWidth: 260 }}>{a.summary}</td>
                    <td className="mono">{a.clientIp ?? '-'}</td>
                    <td>
                      {(a.beforeValue || a.afterValue) && (
                        <button type="button" className="btn sm" onClick={() => setOpen(open === a.auditId ? null : a.auditId)}>
                          {open === a.auditId ? '닫기' : '전/후'}
                        </button>
                      )}
                    </td>
                  </tr>
                  {open === a.auditId && (
                    <tr>
                      <td colSpan={7} className="wrap">
                        <div className="grid">
                          <div className="field"><label>변경 전</label><pre className="code">{JSON.stringify(a.beforeValue, null, 2)}</pre></div>
                          <div className="field"><label>변경 후</label><pre className="code">{JSON.stringify(a.afterValue, null, 2)}</pre></div>
                        </div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <Pager page={page} size={50} total={data.totalElements} onChange={setPage} />
    </>
  );
}

// ───────────── 로그인 이력 (No 237–238) ─────────────

const LOGIN_FILTER = { from: '', to: '', result: '', loginId: '' };

function LoginsTab() {
  const [input, setInput] = useState(LOGIN_FILTER);
  const [filter, setFilter] = useState(LOGIN_FILTER);
  const [page, setPage] = useState(0);
  const [data, setData] = useState({ content: [], totalElements: 0 });
  const [error, setError] = useState(null);
  useEffect(() => {
    api.loginHistory({ ...filter, page, size: 50 }).then(setData).catch((e) => setError(e.message));
  }, [filter, page]);
  return (
    <>
      <form className="row" onSubmit={(e) => { e.preventDefault(); setPage(0); setFilter(input); }} aria-label="로그인 이력 검색">
        <DateRange value={input} onChange={setInput} idPrefix="lh" />
        <SelectField id="lh-result" label="결과" value={input.result} width={130} onChange={(v) => setInput({ ...input, result: v })}
          options={Object.entries(LOGIN_RESULT).map(([k, v]) => ({ value: k, label: v.label }))} />
        <div className="field" style={{ width: 150 }}>
          <label htmlFor="lh-id">계정</label>
          <input id="lh-id" value={input.loginId} onChange={(e) => setInput({ ...input, loginId: e.target.value })} />
        </div>
        <button type="submit" className="btn pri">검색</button>
        <button type="button" className="btn" onClick={() => { setInput(LOGIN_FILTER); setFilter(LOGIN_FILTER); setPage(0); }}>초기화</button>
      </form>
      <ErrorBox error={error} />
      <div className="card flush">
        <div className="scroll">
          <table>
            <thead><tr><th>일시</th><th>계정</th><th>결과</th><th>접속 IP</th></tr></thead>
            <tbody>
              {data.content.length === 0 && <tr><td colSpan={4} className="empty">조건에 맞는 이력이 없습니다.</td></tr>}
              {data.content.map((h) => (
                <tr key={h.historyId}>
                  <td className="mono">{formatDateTime(h.createdAt)}</td>
                  <td>{h.loginId} {!h.registered && <span className="hint">(미등록 계정)</span>}{h.displayName && <span className="muted"> · {h.displayName}</span>}</td>
                  <td><Badge cls={LOGIN_RESULT[h.result]?.cls}>{LOGIN_RESULT[h.result]?.label ?? h.result}</Badge></td>
                  <td className="mono">{h.clientIp}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <Pager page={page} size={50} total={data.totalElements} onChange={setPage} />
    </>
  );
}
