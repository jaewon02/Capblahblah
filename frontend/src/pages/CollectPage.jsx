import { useCallback, useEffect, useState } from 'react';
import { api } from '../api.js';
import { usePermissions } from '../auth.jsx';
import {
  Badge, Bars, DateRange, ErrorBox, Notice, PageHead, Pager, SelectField, Stat, Tabs,
} from '../components/common.jsx';
import { COLLECT_METHODS, JOB_STATUS, formatDateTime, shiftDate, todayIso } from '../format.js';

const TABS = [
  { key: 'targets', label: '수집 대상' },
  { key: 'upload', label: '파일 업로드' },
  { key: 'status', label: '수집 상태' },
  { key: 'history', label: '수집 이력' },
];

/** 로그 수집 관리 (LG_01_01–02 · No 25–54) */
export default function CollectPage() {
  const [tab, setTab] = useState('targets');
  const [logTypes, setLogTypes] = useState([]);
  const [targets, setTargets] = useState([]);
  const [error, setError] = useState(null);

  const loadTargets = useCallback(() => {
    api.targets().then(setTargets).catch((e) => setError(e.message));
  }, []);

  useEffect(() => {
    loadTargets();
    api.logTypes().then(setLogTypes).catch((e) => setError(e.message));
  }, [loadTargets]);

  return (
    <>
      <PageHead title="로그 수집 관리" sub="수집 대상 등록 · Syslog · REST API · 파일 업로드 수집 · 수집 상태와 이력" />
      <Tabs items={TABS} value={tab} onChange={setTab} label="로그 수집 탭" />
      <ErrorBox error={error} />
      {tab === 'targets' && <TargetsTab targets={targets} logTypes={logTypes} reload={loadTargets} />}
      {tab === 'upload' && <UploadTab targets={targets} logTypes={logTypes} />}
      {tab === 'status' && <StatusTab />}
      {tab === 'history' && <HistoryTab targets={targets} />}
    </>
  );
}

// ───────────── 수집 대상 (No 26–36) ─────────────

const EMPTY_TARGET = {
  name: '', ipAddress: '', description: '', logTypeCode: '', collectMethod: 'SYSLOG', syslogProtocol: 'UDP',
  syslogPort: 514, apiUrl: '', apiCredentialRef: '', collectCron: '0 2 * * *', active: true,
};

function TargetsTab({ targets, logTypes, reload }) {
  const { isAdmin, canWrite } = usePermissions();
  const [editing, setEditing] = useState(null);
  const [form, setForm] = useState(EMPTY_TARGET);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);

  const startCreate = () => { setEditing(null); setForm(EMPTY_TARGET); setError(null); };
  const startEdit = (t) => {
    setEditing(t);
    setError(null);
    setForm({ ...EMPTY_TARGET, ...Object.fromEntries(Object.entries(t).map(([k, v]) => [k, v ?? ''])),
      syslogPort: t.syslogPort ?? 514, collectCron: t.collectCron || '0 2 * * *' });
  };
  const set = (patch) => setForm((f) => ({ ...f, ...patch }));

  const save = async (e) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setBusy(true);
    const body = { ...form, syslogPort: form.syslogPort === '' ? null : Number(form.syslogPort) };
    try {
      if (editing) await api.updateTarget(editing.targetId, body);
      else await api.createTarget(body);
      setNotice(editing ? '수정했습니다. 변경 내역은 관리자 이력에 기록됩니다.' : '등록했습니다.');
      startCreate();
      reload();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const remove = async (t) => {
    if (!window.confirm(`'${t.name}' 수집 대상을 삭제할까요?\n이미 수집한 로그는 남고, 삭제 내역은 관리자 이력에 기록됩니다.`)) return;
    try {
      await api.deleteTarget(t.targetId);
      if (editing?.targetId === t.targetId) startCreate();
      reload();
    } catch (err) {
      setError(err.message);
    }
  };

  const runNow = async (t) => {
    setNotice(null);
    setError(null);
    try {
      const r = await api.runTarget(t.targetId);
      if (r.status === 'SUCCESS') setNotice(`${t.name}: ${r.collectedCount}건 수집 (중복 제외 ${r.duplicateCount}건)`);
      else setError(`${t.name}: ${r.errorCause} — ${r.errorMessage}`);
      reload();
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div className="split">
      <div className="card flush grow">
        <div className="scroll">
          <table>
            <thead>
              <tr><th>대상명</th><th>IP</th><th>로그 유형</th><th>수집 방식</th><th>최근 수집</th><th>사용</th>
                <th><span className="sr-only">작업</span></th></tr>
            </thead>
            <tbody>
              {targets.length === 0 && <tr><td colSpan={7} className="empty">등록된 수집 대상이 없습니다.</td></tr>}
              {targets.map((t) => (
                <tr key={t.targetId} className={editing?.targetId === t.targetId ? 'sel' : ''}>
                  <td className="wrap" style={{ minWidth: 140 }}>
                    <div style={{ fontWeight: 600 }}>{t.name}</div>
                    <div className="muted" style={{ fontSize: 12 }}>{t.description}</div>
                  </td>
                  <td className="mono">{t.ipAddress}</td>
                  <td>{t.logTypeName}</td>
                  <td>
                    {t.collectMethodLabel}
                    <div className="muted mono" style={{ fontSize: 12 }}>
                      {t.collectMethod === 'SYSLOG' && `${t.syslogProtocol} ${t.syslogPort}`}
                      {t.collectMethod === 'REST_API' && `cron ${t.collectCron}`}
                    </div>
                  </td>
                  <td className="mono">{formatDateTime(t.lastCollectedAt)}</td>
                  <td>{t.active ? <Badge cls="ok">사용</Badge> : <Badge>중지</Badge>}</td>
                  <td style={{ textAlign: 'right' }}>
                    {t.collectMethod === 'REST_API' && canWrite && (
                      <><button type="button" className="btn sm" onClick={() => runNow(t)}>지금 수집</button>{' '}</>
                    )}
                    {isAdmin && (
                      <>
                        <button type="button" className="btn sm" onClick={() => startEdit(t)}>수정</button>{' '}
                        <button type="button" className="btn sm danger" onClick={() => remove(t)}>삭제</button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <form className="card side-card stack" onSubmit={save} aria-label="수집 대상 등록">
        <div className="card-head" style={{ marginBottom: 0 }}>
          <h2>{editing ? `수집 대상 수정 — ${editing.name}` : '수집 대상 등록'}</h2>
          {editing && <button type="button" className="btn ghost sm" onClick={startCreate}>새로 등록</button>}
        </div>
        {!isAdmin && <div className="hint">수집 대상 등록 · 수정 · 삭제는 관리자만 할 수 있습니다.</div>}
        <ErrorBox error={error} />
        <Notice message={notice} />
        <fieldset disabled={!isAdmin || busy} className="stack" style={{ border: 0, padding: 0, margin: 0 }}>
          <div className="grid2">
            <div className="field">
              <label htmlFor="t-name">대상 이름 *</label>
              <input id="t-name" maxLength={100} value={form.name} onChange={(e) => set({ name: e.target.value })} placeholder="예: web-01" />
            </div>
            <div className="field">
              <label htmlFor="t-ip">IP *</label>
              <input id="t-ip" value={form.ipAddress} onChange={(e) => set({ ipAddress: e.target.value })} placeholder="10.0.0.31" />
            </div>
          </div>
          <div className="field">
            <label htmlFor="t-desc">설명</label>
            <input id="t-desc" maxLength={500} value={form.description} onChange={(e) => set({ description: e.target.value })} />
          </div>
          <div className="grid2">
            <SelectField id="t-lt" label="로그 유형 *" value={form.logTypeCode} width="auto" all="선택"
              onChange={(v) => set({ logTypeCode: v })}
              options={logTypes.map((l) => ({ value: l.logTypeCode, label: l.name }))} />
            <SelectField id="t-cm" label="수집 방식 *" value={form.collectMethod} width="auto" all={null}
              onChange={(v) => set({ collectMethod: v })} options={COLLECT_METHODS} />
          </div>
          {form.collectMethod === 'SYSLOG' && (
            <div className="grid2">
              <SelectField id="t-proto" label="프로토콜" value={form.syslogProtocol} width="auto" all={null}
                onChange={(v) => set({ syslogProtocol: v })}
                options={['UDP', 'TCP', 'TLS'].map((p) => ({ value: p, label: p }))} />
              <div className="field">
                <label htmlFor="t-port">포트</label>
                <input id="t-port" type="number" min={1} max={65535} value={form.syslogPort}
                  onChange={(e) => set({ syslogPort: e.target.value })} />
              </div>
            </div>
          )}
          {form.collectMethod === 'REST_API' && (
            <>
              <div className="field">
                <label htmlFor="t-url">API URL *</label>
                <input id="t-url" maxLength={500} value={form.apiUrl} onChange={(e) => set({ apiUrl: e.target.value })} placeholder="https://…" />
              </div>
              <div className="grid2">
                <div className="field">
                  <label htmlFor="t-cred">인증정보 참조</label>
                  <input id="t-cred" maxLength={200} value={form.apiCredentialRef} placeholder="vault:siem/api-token"
                    onChange={(e) => set({ apiCredentialRef: e.target.value })} />
                </div>
                <div className="field">
                  <label htmlFor="t-cron">수집 주기 (cron)</label>
                  <input id="t-cron" className="mono" value={form.collectCron} onChange={(e) => set({ collectCron: e.target.value })} />
                </div>
              </div>
              <div className="hint">토큰 원문은 저장하지 않습니다. 참조 이름에 맞는 환경변수(SIEM_SECRET_…)에 토큰을 둡니다.</div>
            </>
          )}
          {form.collectMethod === 'FILE_UPLOAD' && <div className="hint">‘파일 업로드’ 탭에서 이 대상으로 로그 파일을 올립니다.</div>}
          <label className="check">
            <input type="checkbox" checked={form.active} onChange={(e) => set({ active: e.target.checked })} /> 수집 사용
          </label>
          <div className="actions">
            {editing && <button type="button" className="btn" onClick={startCreate}>취소</button>}
            <button type="submit" className="btn pri">{editing ? '저장' : '등록'}</button>
          </div>
        </fieldset>
      </form>
    </div>
  );
}

// ───────────── 파일 업로드 (No 41–42) ─────────────

function UploadTab({ targets, logTypes }) {
  const { canWrite } = usePermissions();
  const [targetId, setTargetId] = useState('');
  const [logType, setLogType] = useState('');
  const [file, setFile] = useState(null);
  const [inputKey, setInputKey] = useState(0);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  const submit = async (e) => {
    e.preventDefault();
    setError(null);
    setResult(null);
    setBusy(true);
    const form = new FormData();
    form.append('targetId', targetId);
    if (logType) form.append('logTypeCode', logType);
    form.append('file', file);
    try {
      setResult(await api.upload(form));
      setFile(null);
      setInputKey((k) => k + 1);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const target = targets.find((t) => String(t.targetId) === targetId);
  return (
    <form className="card stack" style={{ maxWidth: 560 }} onSubmit={submit}>
      <h2 style={{ margin: 0 }}>로그 파일 업로드</h2>
      <div className="hint">업로드한 파일은 원문 그대로 저장되고, 저장 직후 자동으로 파싱됩니다. 같은 원문은 중복으로 제외합니다.</div>
      <ErrorBox error={error} />
      {result && (
        result.status === 'SUCCESS'
          ? <Notice message={`${result.collectedCount.toLocaleString()}건 저장 · 중복 제외 ${result.duplicateCount.toLocaleString()}건 (수집 작업 #${result.jobId})`} />
          : <div className="error">파일을 읽지 못했습니다 (인코딩 감지 실패). 수집 상태 탭의 오류 목록에서 확인할 수 있습니다.</div>
      )}
      <fieldset disabled={!canWrite || busy} className="stack" style={{ border: 0, padding: 0, margin: 0 }}>
        <SelectField id="u-target" label="수집 대상 *" value={targetId} width="auto" all="선택" onChange={setTargetId}
          options={targets.map((t) => ({ value: String(t.targetId), label: `${t.name} (${t.collectMethodLabel})` }))} />
        <SelectField id="u-lt" label="로그 유형" value={logType} width="auto"
          all={target ? `대상 설정값 (${target.logTypeName})` : '대상 설정값'} onChange={setLogType}
          options={logTypes.map((l) => ({ value: l.logTypeCode, label: l.name }))} />
        <div className="field">
          <label htmlFor="u-file">로그 파일 * <span className="hint">(텍스트 · UTF-8 또는 CP949)</span></label>
          <input key={inputKey} id="u-file" type="file" accept=".log,.txt,.csv,.json,text/plain"
            onChange={(e) => setFile(e.target.files[0] || null)} />
        </div>
        <div className="actions">
          <button type="submit" className="btn pri" disabled={!targetId || !file}>{busy ? '업로드 중…' : '업로드'}</button>
        </div>
      </fieldset>
      {!canWrite && <div className="hint">조회 전용 계정은 업로드할 수 없습니다.</div>}
    </form>
  );
}

// ───────────── 수집 상태: 통계 · 오류 (No 45–49) ─────────────

function StatusTab() {
  const [range, setRange] = useState({ from: shiftDate(todayIso(), -6), to: todayIso() });
  const [applied, setApplied] = useState(range);
  const [stats, setStats] = useState(null);
  const [errors, setErrors] = useState({ content: [], totalElements: 0 });
  const [page, setPage] = useState(0);
  const [error, setError] = useState(null);

  useEffect(() => {
    api.collectStats(applied).then(setStats).catch((e) => setError(e.message));
  }, [applied]);
  useEffect(() => {
    api.collectJobs({ errors: true, page, size: 20 }).then(setErrors).catch((e) => setError(e.message));
  }, [page]);

  return (
    <>
      <ErrorBox error={error} />
      <form className="row" onSubmit={(e) => { e.preventDefault(); setApplied(range); }}>
        <DateRange value={range} onChange={setRange} idPrefix="cs" />
        <button type="submit" className="btn pri">조회</button>
      </form>
      {stats && (
        <>
          <div className="stats">
            <Stat label="수집 건수" value={stats.total} />
            <Stat label="중복 제외" value={stats.duplicateCount} />
            <Stat label="수집 실패 작업" value={stats.failCount} tone={stats.failCount ? 'crit' : undefined} />
            <Stat label="일부 실패 작업" value={stats.partialCount} tone={stats.partialCount ? 'med' : undefined} />
          </div>
          <div className="card">
            <h2>대상별 수집 건수</h2>
            <Bars items={stats.targets.map((t) => ({ label: t.name + (t.deleted ? ' (삭제)' : ''), value: t.count }))} />
          </div>
        </>
      )}
      <div className="card flush">
        <div className="card-head" style={{ padding: '12px 20px 0' }}>
          <h2>수집 오류 <span className="muted" style={{ fontWeight: 400 }}>{errors.totalElements}건</span></h2>
        </div>
        <div className="scroll">
          <table>
            <thead><tr><th>발생 시각</th><th>수집 대상</th><th>방식</th><th>결과</th><th>오류 원인</th><th>메시지</th></tr></thead>
            <tbody>
              {errors.content.length === 0 && <tr><td colSpan={6} className="empty">수집 오류가 없습니다.</td></tr>}
              {errors.content.map((j) => (
                <tr key={j.jobId}>
                  <td className="mono">{formatDateTime(j.startedAt)}</td>
                  <td>{j.targetName}{j.fileName && <div className="muted" style={{ fontSize: 12 }}>{j.fileName}</div>}</td>
                  <td>{j.collectMethodLabel}</td>
                  <td><Badge cls={JOB_STATUS[j.status].cls}>{JOB_STATUS[j.status].label}</Badge></td>
                  <td className="wrap">{j.errorCause}</td>
                  <td className="wrap mono" style={{ fontSize: 12 }}>{j.errorMessage}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <Pager page={page} size={20} total={errors.totalElements} onChange={setPage} />
    </>
  );
}

// ───────────── 수집 이력 · 검색 (No 50–54) ─────────────

const EMPTY_FILTER = { from: '', to: '', targetId: '', status: '' };

function HistoryTab({ targets }) {
  const [input, setInput] = useState(EMPTY_FILTER);
  const [filter, setFilter] = useState(EMPTY_FILTER);
  const [page, setPage] = useState(0);
  const [data, setData] = useState({ content: [], totalElements: 0 });
  const [error, setError] = useState(null);

  useEffect(() => {
    api.collectJobs({ ...filter, page, size: 50 }).then(setData).catch((e) => setError(e.message));
  }, [filter, page]);

  const search = (e) => {
    e.preventDefault();
    if (input.from && input.to && input.from > input.to) return setError('시작일이 종료일보다 늦습니다.');
    setError(null);
    setPage(0);
    setFilter(input);
    return undefined;
  };

  return (
    <>
      <form className="row" onSubmit={search} aria-label="수집 이력 검색">
        <DateRange value={input} onChange={setInput} idPrefix="ch" />
        <SelectField id="ch-target" label="수집 대상" value={input.targetId} onChange={(v) => setInput({ ...input, targetId: v })}
          options={targets.map((t) => ({ value: String(t.targetId), label: t.name }))} />
        <SelectField id="ch-status" label="결과" value={input.status} width={120} onChange={(v) => setInput({ ...input, status: v })}
          options={Object.entries(JOB_STATUS).map(([k, v]) => ({ value: k, label: v.label }))} />
        <button type="submit" className="btn pri">검색</button>
        <button type="button" className="btn" onClick={() => { setInput(EMPTY_FILTER); setFilter(EMPTY_FILTER); setPage(0); }}>초기화</button>
      </form>
      <ErrorBox error={error} />
      <div className="card flush">
        <div className="scroll">
          <table>
            <thead>
              <tr><th>수집 일시</th><th>수집 대상</th><th>방식</th><th>실행</th><th className="num">수집 건수</th>
                <th className="num">중복 제외</th><th>결과</th><th>종료</th></tr>
            </thead>
            <tbody>
              {data.content.length === 0 && <tr><td colSpan={8} className="empty">조건에 맞는 수집 이력이 없습니다.</td></tr>}
              {data.content.map((j) => (
                <tr key={j.jobId}>
                  <td className="mono">{formatDateTime(j.startedAt)}</td>
                  <td>{j.targetName}{j.fileName && <div className="muted" style={{ fontSize: 12 }}>{j.fileName}</div>}</td>
                  <td>{j.collectMethodLabel}</td>
                  <td>{j.triggerType === 'AUTO' ? '자동' : '수동'}</td>
                  <td className="num">{j.collectedCount.toLocaleString()}</td>
                  <td className="num">{j.duplicateCount.toLocaleString()}</td>
                  <td>
                    <Badge cls={JOB_STATUS[j.status].cls}>{JOB_STATUS[j.status].label}</Badge>
                    {j.errorCause && <div className="muted" style={{ fontSize: 12 }}>{j.errorCause}</div>}
                  </td>
                  <td className="mono">{formatDateTime(j.finishedAt)}</td>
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
