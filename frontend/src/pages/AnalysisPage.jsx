import { useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api } from '../api.js';
import { useAuth, usePermissions } from '../auth.jsx';
import {
  Badge, Bars, DateRange, ErrorBox, Modal, Notice, PageHead, Pager, SelectField, SeverityBadge, Tabs,
} from '../components/common.jsx';
import { ALERT_STATUS, OVERRIDE_STATUS, SEVERITIES, formatDateTime, severityLabel } from '../format.js';

const TABS = [
  { key: 'results', label: '분석 결과' },
  { key: 'classify', label: '이벤트 유형 분류' },
  { key: 'overrides', label: '위험 등급 재정의' },
];

/** 로그 분석 및 위험 등급 관리 (No 86–116) */
export default function AnalysisPage() {
  const [params] = useSearchParams();
  const [tab, setTab] = useState('results');
  const [logTypes, setLogTypes] = useState([]);
  const [error, setError] = useState(null);

  const threatParam = Number(params.get('threat')) || null;

  useEffect(() => {
    api.logTypes().then(setLogTypes).catch((e) => setError(e.message));
  }, []);

  // 다른 화면 · 탭에서 특정 위협 이벤트로 이동 (?threat=ID)
  useEffect(() => {
    if (threatParam) setTab('results');
  }, [threatParam]);

  return (
    <>
      <PageHead title="로그 분석 · 위험 등급" sub="탐지 이벤트 분석 · 연관 이벤트 · 3줄 흐름 요약 · 위험 등급(5단계) 재정의 요청과 승인" />
      <Tabs items={TABS} value={tab} onChange={setTab} label="분석 탭" />
      <ErrorBox error={error} />
      {tab === 'results' && <ResultsTab key={threatParam ?? 0} logTypes={logTypes} initialThreat={threatParam} />}
      {tab === 'classify' && <ClassifyTab />}
      {tab === 'overrides' && <OverridesTab />}
    </>
  );
}

// ───────────── 분석 결과 (No 97–101, 112–116) + 상세 분석 (No 90–96) ─────────────

const FILTER = { from: '', to: '', logTypeCode: '', severity: '' };

function ResultsTab({ logTypes, initialThreat }) {
  const [input, setInput] = useState(FILTER);
  const [filter, setFilter] = useState(FILTER);
  const [page, setPage] = useState(0);
  const [data, setData] = useState({ content: [], totalElements: 0 });
  const [counts, setCounts] = useState([]);
  const [selectedId, setSelectedId] = useState(initialThreat);
  const [error, setError] = useState(null);

  const load = useCallback(() => {
    api.analysisResults({ ...filter, page, size: 50 }).then((d) => {
      setData(d);
      setSelectedId((cur) => cur ?? d.content[0]?.threatId ?? null);
    }).catch((e) => setError(e.message));
    api.severityCounts({ from: filter.from, to: filter.to }).then(setCounts).catch((e) => setError(e.message));
  }, [filter, page]);
  useEffect(load, [load]);

  const search = (e) => {
    e.preventDefault();
    setError(null);
    setPage(0);
    setFilter(input);
  };

  return (
    <>
      <div className="row" role="group" aria-label="위험 등급별 위협 건수">
        <button type="button" className={`chip ${filter.severity === '' ? 'on' : ''}`}
          onClick={() => { setInput({ ...input, severity: '' }); setFilter({ ...filter, severity: '' }); setPage(0); }}>
          전체 <b>{counts.reduce((a, c) => a + c.count, 0)}</b>
        </button>
        {counts.map((c) => (
          <button key={c.severity} type="button" className={`chip ${filter.severity === c.severity ? 'on' : ''}`}
            aria-pressed={filter.severity === c.severity}
            onClick={() => { setInput({ ...input, severity: c.severity }); setFilter({ ...filter, severity: c.severity }); setPage(0); }}>
            <SeverityBadge value={c.severity} /> <b>{c.count}</b>
          </button>
        ))}
      </div>
      <form className="row" onSubmit={search} aria-label="분석 결과 검색">
        <DateRange value={input} onChange={setInput} idPrefix="a" />
        <SelectField id="a-lt" label="이벤트 유형(분류)" value={input.logTypeCode} width={150} onChange={(v) => setInput({ ...input, logTypeCode: v })}
          options={logTypes.map((l) => ({ value: l.logTypeCode, label: l.name }))} />
        <SelectField id="a-sev" label="위험 등급" value={input.severity} width={120} onChange={(v) => setInput({ ...input, severity: v })}
          options={SEVERITIES.map((s) => ({ value: s, label: severityLabel(s) }))} />
        <button type="submit" className="btn pri">검색</button>
        <button type="button" className="btn" onClick={() => { setInput(FILTER); setFilter(FILTER); setPage(0); }}>초기화</button>
      </form>
      <ErrorBox error={error} />
      <div className="split">
        <div className="card flush grow">
          <div className="scroll">
            <table>
              <thead><tr><th>탐지 시각</th><th>규칙 · 분석 내용</th><th>분류</th><th>대상</th><th>등급</th><th>경보</th></tr></thead>
              <tbody>
                {data.content.length === 0 && <tr><td colSpan={6} className="empty">조건에 맞는 분석 결과가 없습니다.</td></tr>}
                {data.content.map((t) => (
                  <tr key={t.threatId} className={`click ${t.threatId === selectedId ? 'sel' : ''}`} onClick={() => setSelectedId(t.threatId)}>
                    <td className="mono">{formatDateTime(t.detectedAt)}</td>
                    <td className="wrap" style={{ minWidth: 220 }}>
                      <div>{t.ruleName}</div>
                      <div className="muted" style={{ fontSize: 12 }}>{t.cause ?? `${t.eventCount}건 근거 이벤트`}</div>
                    </td>
                    <td>{t.logTypeName}</td>
                    <td className="mono">{t.groupKey ?? '-'}</td>
                    <td>
                      <SeverityBadge value={t.severity} />
                      {t.severity !== t.originalSeverity && <div className="hint">원래 {severityLabel(t.originalSeverity)}</div>}
                    </td>
                    <td>{t.alertNo ? <span className={`b ${ALERT_STATUS[t.alertStatus].cls}`}>{ALERT_STATUS[t.alertStatus].label}</span> : <span className="muted">-</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
        <ThreatDetail threatId={selectedId} onChanged={load} />
      </div>
      <Pager page={page} size={50} total={data.totalElements} onChange={setPage} />
    </>
  );
}

function ThreatDetail({ threatId, onChanged }) {
  const { canWrite } = usePermissions();
  const [detail, setDetail] = useState(null);
  const [relatedBy, setRelatedBy] = useState(null);
  const [requesting, setRequesting] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const load = useCallback(() => {
    if (threatId == null) return setDetail(null);
    api.threatAnalysis(threatId).then(setDetail).catch((e) => setError(e.message));
    return undefined;
  }, [threatId]);
  useEffect(() => { setRelatedBy(null); setError(null); load(); }, [load]);

  const summarize = async () => {
    setBusy(true);
    setError(null);
    try {
      setDetail(await api.summarize(threatId));
      onChanged();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  if (threatId == null) {
    return <div className="card side-card muted">왼쪽 목록에서 위협 이벤트를 선택하세요.</div>;
  }
  if (!detail) return <div className="card side-card"><ErrorBox error={error} /></div>;
  const pending = detail.overrides.find((o) => o.status === 'PENDING');

  return (
    <div className="card side-card stack" style={{ gap: 14 }}>
      <div className="card-head" style={{ marginBottom: 0 }}>
        <h2>{detail.threatNo}</h2>
        <SeverityBadge value={detail.severity} />
      </div>
      <ErrorBox error={error} />
      <div className="kv">
        <span className="muted">규칙</span><span>{detail.ruleName} <span className="muted">v{detail.ruleVersion}</span></span>
        <span className="muted">발생 원인</span><span>{detail.cause ?? <span className="muted">요약 생성 시 채워집니다</span>}</span>
        <span className="muted">기간</span><span className="mono">{formatDateTime(detail.firstEventTime)} ~ {formatDateTime(detail.lastEventTime)}</span>
        <span className="muted">탐지 근거</span><span className="mono">{detail.evidence?.cond} · <span style={{ color: 'var(--high)' }}>{detail.evidence?.observed}</span></span>
        <span className="muted">근거 이벤트</span>
        <span>{detail.eventTypes.map((e) => `${e.eventTypeCode} ${e.count}건`).join(', ') || '-'}</span>
        <span className="muted">위험 등급</span>
        <span>
          <SeverityBadge value={detail.severity} />
          {detail.severity !== detail.originalSeverity && <span className="muted"> (자동 부여 {severityLabel(detail.originalSeverity)})</span>}
        </span>
        <span className="muted">경보</span>
        <span>{detail.alertNo ? <Link to="/alerts">{detail.alertNo} ({ALERT_STATUS[detail.alertStatus].label}{detail.falsePositive ? ' · 오탐' : ''})</Link> : '생성 안 됨'}</span>
      </div>

      {/* 관련 로그 원문 (No 91) */}
      <div className="field">
        <label>관련 로그 원문 (최근 {detail.logs.length}건{detail.linkedLogCount > detail.logs.length ? ` / 전체 ${detail.linkedLogCount}건` : ''})</label>
        <pre className="code" style={{ maxHeight: 160 }}>{detail.logs.map((l) => l.raw).filter(Boolean).join('\n') || '연결된 로그가 없습니다.'}</pre>
      </div>

      {/* 이벤트 흐름 3줄 요약 (No 95–96) */}
      <div className="field">
        <div className="card-head" style={{ marginBottom: 0 }}>
          <label>이벤트 흐름 요약 (3줄)</label>
          {canWrite && (
            <button type="button" className="btn sm" disabled={busy} onClick={summarize}>
              {detail.flowSummary ? '다시 요약' : '요약 생성'}
            </button>
          )}
        </div>
        {detail.flowSummary
          ? <ol style={{ margin: 0, paddingLeft: 20, lineHeight: 1.7 }}>{detail.flowSummary.split('\n').map((l) => <li key={l}>{l}</li>)}</ol>
          : <div className="muted">아직 요약이 없습니다.</div>}
        {detail.summaryGeneratedAt && <span className="hint">생성 {formatDateTime(detail.summaryGeneratedAt)}</span>}
      </div>

      {/* 연관 이벤트 (No 92–94) */}
      <div className="field">
        <label>연관 이벤트 분석</label>
        <div className="row">
          <button type="button" className={`chip ${relatedBy === 'ip' ? 'on' : ''}`} disabled={!detail.sourceIp}
            onClick={() => setRelatedBy(relatedBy === 'ip' ? null : 'ip')}>
            동일 IP {detail.sourceIp ? `(${detail.relatedIpEventCount.toLocaleString()})` : '없음'}
          </button>
          <button type="button" className={`chip ${relatedBy === 'account' ? 'on' : ''}`} disabled={!detail.userAccount}
            onClick={() => setRelatedBy(relatedBy === 'account' ? null : 'account')}>
            동일 계정 {detail.userAccount ? `(${detail.relatedUserEventCount.toLocaleString()})` : '없음'}
          </button>
        </div>
        {relatedBy && <Related threatId={threatId} by={relatedBy} />}
      </div>

      {/* 위험 등급 재정의 (No 102–111) */}
      <div className="field">
        <div className="card-head" style={{ marginBottom: 0 }}>
          <label>위험 등급 재정의</label>
          {canWrite && !pending && <button type="button" className="btn sm" onClick={() => setRequesting(true)}>재정의 요청</button>}
        </div>
        {detail.overrides.length === 0 && <div className="muted">요청 이력이 없습니다.</div>}
        {detail.overrides.map((o) => (
          <div key={o.overrideId} style={{ fontSize: 13 }}>
            <Badge cls={OVERRIDE_STATUS[o.status].cls}>{OVERRIDE_STATUS[o.status].label}</Badge>{' '}
            {severityLabel(o.fromSeverity)} → {severityLabel(o.toSeverity)}{' '}
            <span className="muted">{o.requestedByName} · {formatDateTime(o.requestedAt)}</span>
            <div className="muted" style={{ fontSize: 12 }}>사유: {o.reason}</div>
            {o.processedAt && <div className="muted" style={{ fontSize: 12 }}>처리: {o.processedByName} · {formatDateTime(o.processedAt)}{o.processComment ? ` · ${o.processComment}` : ''}</div>}
          </div>
        ))}
      </div>

      {requesting && (
        <OverrideRequest threat={detail} onClose={() => setRequesting(false)}
          onDone={() => { setRequesting(false); load(); onChanged(); }} />
      )}
    </div>
  );
}

function Related({ threatId, by }) {
  const [page, setPage] = useState(0);
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => {
    api.related(threatId, { by, page, size: 10 }).then(setData).catch((e) => setError(e.message));
  }, [threatId, by, page]);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <div className="muted">불러오는 중…</div>;
  return (
    <div className="stack" style={{ gap: 8 }}>
      {data.threats.length > 0 && (
        <div style={{ fontSize: 13 }}>
          같은 {by === 'ip' ? 'IP' : '계정'}의 다른 탐지:{' '}
          {data.threats.map((t) => <span key={t.threatId} style={{ marginRight: 8 }}><span className="mono">{t.threatNo}</span> <SeverityBadge value={t.severity} /></span>)}
        </div>
      )}
      <div className="scroll">
        <table>
          <tbody>
            {data.events.content.map((e) => (
              <tr key={e.eventId}>
                <td className="mono" style={{ fontSize: 12 }}>{formatDateTime(e.eventTime)}</td>
                <td style={{ fontSize: 12 }}>{e.eventTypeCode}</td>
                <td style={{ fontSize: 12 }}>{by === 'ip' ? e.userAccount ?? '-' : e.sourceIp ?? '-'}</td>
                <td style={{ fontSize: 12 }}>{e.hostName}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Pager page={page} size={10} total={data.events.totalElements} onChange={setPage} />
    </div>
  );
}

function OverrideRequest({ threat, onClose, onDone }) {
  const [to, setTo] = useState('');
  const [reason, setReason] = useState('');
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.requestOverride({ threatId: threat.threatId, toSeverity: to, reason });
      onDone();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal title={`위험 등급 재정의 요청 — ${threat.threatNo}`} onClose={onClose}>
      <form className="stack" onSubmit={submit}>
        <ErrorBox error={error} />
        <div className="kv"><span className="muted">현재 등급</span><span><SeverityBadge value={threat.severity} /></span></div>
        <SelectField id="ov-to" label="변경할 등급 *" value={to} width="auto" all="선택" onChange={setTo}
          options={SEVERITIES.filter((s) => s !== threat.severity).map((s) => ({ value: s, label: severityLabel(s) }))} />
        <div className="field">
          <label htmlFor="ov-reason">변경 사유 *</label>
          <textarea id="ov-reason" maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} />
          <span className="hint">요청은 관리자 승인 후 적용됩니다. 본인이 요청한 건은 본인이 승인할 수 없습니다.</span>
        </div>
        <div className="actions">
          <button type="button" className="btn" onClick={onClose}>취소</button>
          <button type="submit" className="btn pri" disabled={busy || !to || !reason.trim()}>요청</button>
        </div>
      </form>
    </Modal>
  );
}

// ───────────── 이벤트 유형 분류 (No 87–89) ─────────────

function ClassifyTab() {
  const [range, setRange] = useState({ from: '', to: '' });
  const [applied, setApplied] = useState(range);
  const [data, setData] = useState([]);
  const [error, setError] = useState(null);
  useEffect(() => {
    api.classify(applied).then(setData).catch((e) => setError(e.message));
  }, [applied]);
  return (
    <>
      <form className="row" onSubmit={(e) => { e.preventDefault(); setApplied(range); }}>
        <DateRange value={range} onChange={setRange} idPrefix="cl" />
        <button type="submit" className="btn pri">조회</button>
      </form>
      <ErrorBox error={error} />
      <div className="card">
        <h2>인증 · 시스템 · 네트워크 · 웹 분류</h2>
        <Bars items={data.map((t) => ({ label: t.name, value: t.count }))} />
      </div>
      <div className="grid">
        {data.map((t) => (
          <div key={t.logTypeCode} className="card">
            <h2>{t.name} <span className="muted" style={{ fontWeight: 400 }}>{t.count.toLocaleString()}건</span></h2>
            <Bars items={t.eventTypes.map((e) => ({ label: e.name ?? e.eventTypeCode, value: e.count }))} empty="이벤트가 없습니다." />
            {t.eventTypes.some((e) => e.attackType) && (
              <div className="hint" style={{ marginTop: 8 }}>
                공격 유형: {[...new Set(t.eventTypes.map((e) => e.attackType).filter(Boolean))].join(', ')}
              </div>
            )}
          </div>
        ))}
      </div>
    </>
  );
}

// ───────────── 위험 등급 재정의 요청 이력 · 처리 (No 106–111) ─────────────

function OverridesTab() {
  const { user } = useAuth();
  const { isAdmin } = usePermissions();
  const [status, setStatus] = useState('');
  const [page, setPage] = useState(0);
  const [data, setData] = useState({ content: [], totalElements: 0 });
  const [processing, setProcessing] = useState(null); // { override, approve }
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);

  const load = useCallback(() => {
    api.overrides({ status, page, size: 50 }).then(setData).catch((e) => setError(e.message));
  }, [status, page]);
  useEffect(load, [load]);

  return (
    <>
      <div className="row" role="group" aria-label="처리 상태">
        {[['', '전체'], ['PENDING', '대기'], ['APPROVED', '승인'], ['REJECTED', '반려']].map(([k, label]) => (
          <button key={k} type="button" className={`chip ${status === k ? 'on' : ''}`} aria-pressed={status === k}
            onClick={() => { setStatus(k); setPage(0); }}>{label}</button>
        ))}
      </div>
      <ErrorBox error={error} />
      <Notice message={notice} />
      <div className="card flush">
        <div className="scroll">
          <table>
            <thead><tr><th>요청 일시</th><th>대상 이벤트</th><th>등급 변경</th><th>사유</th><th>요청자</th><th>상태</th><th>처리</th></tr></thead>
            <tbody>
              {data.content.length === 0 && <tr><td colSpan={7} className="empty">재정의 요청이 없습니다.</td></tr>}
              {data.content.map((o) => (
                <tr key={o.overrideId}>
                  <td className="mono">{formatDateTime(o.requestedAt)}</td>
                  <td><Link className="mono" to={`/analysis?threat=${o.threatId}`}>{o.threatNo}</Link><div className="muted" style={{ fontSize: 12 }}>{o.ruleName}</div></td>
                  <td><SeverityBadge value={o.fromSeverity} /> → <SeverityBadge value={o.toSeverity} /></td>
                  <td className="wrap" style={{ minWidth: 200, fontSize: 13 }}>{o.reason}</td>
                  <td>{o.requestedByName}</td>
                  <td><Badge cls={OVERRIDE_STATUS[o.status].cls}>{OVERRIDE_STATUS[o.status].label}</Badge></td>
                  <td className="wrap" style={{ minWidth: 160 }}>
                    {o.status === 'PENDING' && isAdmin && o.requestedBy !== user.userId && (
                      <>
                        <button type="button" className="btn sm pri" onClick={() => setProcessing({ o, approve: true })}>승인</button>{' '}
                        <button type="button" className="btn sm" onClick={() => setProcessing({ o, approve: false })}>반려</button>
                      </>
                    )}
                    {o.status === 'PENDING' && isAdmin && o.requestedBy === user.userId && <span className="hint">본인 요청은 다른 관리자가 처리</span>}
                    {o.status !== 'PENDING' && (
                      <span className="muted" style={{ fontSize: 12 }}>
                        {o.processedByName} · {formatDateTime(o.processedAt)}{o.processComment ? <><br />{o.processComment}</> : null}
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <Pager page={page} size={50} total={data.totalElements} onChange={setPage} />
      {processing && (
        <ProcessDialog {...processing} onClose={() => setProcessing(null)}
          onDone={(msg) => { setProcessing(null); setNotice(msg); load(); }} />
      )}
    </>
  );
}

function ProcessDialog({ o, approve, onClose, onDone }) {
  const [comment, setComment] = useState('');
  const [error, setError] = useState(null);
  const submit = async (e) => {
    e.preventDefault();
    try {
      if (approve) await api.approveOverride(o.overrideId, comment);
      else await api.rejectOverride(o.overrideId, comment);
      onDone(`${o.threatNo} 재정의 요청을 ${approve ? '승인' : '반려'}했습니다.`);
    } catch (err) {
      setError(err.message);
    }
  };
  return (
    <Modal title={`재정의 요청 ${approve ? '승인' : '반려'} — ${o.threatNo}`} onClose={onClose}>
      <form className="stack" onSubmit={submit}>
        <ErrorBox error={error} />
        <div className="kv">
          <span className="muted">등급 변경</span><span><SeverityBadge value={o.fromSeverity} /> → <SeverityBadge value={o.toSeverity} /></span>
          <span className="muted">사유</span><span>{o.reason}</span>
          <span className="muted">요청자</span><span>{o.requestedByName}</span>
        </div>
        {approve && <div className="hint">승인하면 위협 이벤트 · 경보 · 근거 이벤트의 위험 등급이 바뀌고 변경 전후 이력이 남습니다.</div>}
        <div className="field">
          <label htmlFor="pc-comment">처리 의견</label>
          <textarea id="pc-comment" maxLength={500} value={comment} onChange={(e) => setComment(e.target.value)} />
        </div>
        <div className="actions">
          <button type="button" className="btn" onClick={onClose}>취소</button>
          <button type="submit" className={`btn ${approve ? 'pri' : 'danger'}`}>{approve ? '승인' : '반려'}</button>
        </div>
      </form>
    </Modal>
  );
}
