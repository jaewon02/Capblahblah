import { Fragment, useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../api.js';
import { useColumns, usePermissions } from '../auth.jsx';
import {
  Badge, DateRange, ErrorBox, Notice, PageHead, Pager, SelectField, SeverityBadge, Stat, Tabs,
} from '../components/common.jsx';
import { PARSE_STATUS, SEVERITIES, formatDateTime, severityLabel } from '../format.js';

const TABS = [
  { key: 'raw', label: '원본 로그' },
  { key: 'events', label: '정규화 이벤트' },
  { key: 'parse', label: '파싱 결과 · 오류' },
  { key: 'rules', label: '파싱 규칙' },
];

/** 로그 조회 및 파싱 · 정규화 (LG_01_03–05 · No 55–85) */
export default function LogsPage() {
  const [tab, setTab] = useState('raw');
  const [eventId, setEventId] = useState(null); // 원본 로그 상세 → 정규화 이벤트로 이동
  const [codes, setCodes] = useState({ targets: [], logTypes: [], eventTypes: [], categories: [] });
  const [error, setError] = useState(null);

  useEffect(() => {
    Promise.all([api.targetCodes(), api.logTypes(), api.eventTypes(), api.parseCategories()])
      .then(([targets, logTypes, eventTypes, categories]) => setCodes({ targets, logTypes, eventTypes, categories }))
      .catch((e) => setError(e.message));
  }, []);

  return (
    <>
      <PageHead title="로그 조회 · 파싱" sub="원본 로그 원문 확인 · 카테고리별 파싱 규칙 적용 · 공통 형식(JSON) 정규화 결과" />
      <Tabs items={TABS} value={tab} onChange={setTab} label="로그 조회 탭" />
      <ErrorBox error={error} />
      {tab === 'raw' && <RawTab codes={codes} onOpenEvent={(id) => { setEventId(id); setTab('events'); }} />}
      {tab === 'events' && <EventsTab codes={codes} initialId={eventId} />}
      {tab === 'parse' && <ParseTab />}
      {tab === 'rules' && <RulesTab />}
    </>
  );
}

// ───────────── 원본 로그 (No 56–63 · LG_01_03–04) ─────────────

const RAW_FILTER = { from: '', to: '', targetId: '', logTypeCode: '', parseStatus: '', keyword: '' };

function RawTab({ codes, onOpenEvent }) {
  const { canWrite } = usePermissions();
  const col = useColumns();
  const [input, setInput] = useState(RAW_FILTER);
  const [filter, setFilter] = useState(RAW_FILTER);
  const [page, setPage] = useState(0);
  const [data, setData] = useState({ content: [], totalElements: 0 });
  const [selectedId, setSelectedId] = useState(null);
  const [detail, setDetail] = useState(null);
  const [checked, setChecked] = useState(new Set());
  const [category, setCategory] = useState('');
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);

  const load = useCallback(() => {
    api.rawLogs({ ...filter, page, size: 50 }).then(setData).catch((e) => setError(e.message));
  }, [filter, page]);
  useEffect(load, [load]);

  useEffect(() => {
    if (selectedId == null) return setDetail(null);
    let alive = true;
    api.rawLog(selectedId).then((d) => alive && setDetail(d)).catch((e) => alive && setError(e.message));
    return () => { alive = false; };
  }, [selectedId]);

  const search = (e) => {
    e.preventDefault();
    setPage(0);
    setChecked(new Set());
    setFilter(input);
  };

  const toggle = (id) => setChecked((s) => {
    const n = new Set(s);
    if (n.has(id)) n.delete(id); else n.add(id);
    return n;
  });

  // 사용자가 선택한 원문에 카테고리 파싱 규칙 적용 (LG_01_03). 이미 성공한 로그는 서버에서 건너뜀
  const parseSelected = async (ids) => {
    setError(null);
    setNotice(null);
    try {
      const r = await api.runParse({ rawLogIds: ids, category: category || null });
      setNotice(`파싱 ${r.total}건 — 성공 ${r.success} · 실패 ${r.fail}`);
      setChecked(new Set());
      load();
      if (selectedId) api.rawLog(selectedId).then(setDetail);
    } catch (e) {
      setError(e.message);
    }
  };

  return (
    <>
      <form className="row" onSubmit={search} aria-label="원본 로그 검색">
        <DateRange value={input} onChange={setInput} idPrefix="r" />
        <SelectField id="r-target" label="수집 대상" value={input.targetId} onChange={(v) => setInput({ ...input, targetId: v })}
          options={codes.targets.map((t) => ({ value: String(t.targetId), label: t.name }))} />
        <SelectField id="r-lt" label="로그 유형" value={input.logTypeCode} width={120} onChange={(v) => setInput({ ...input, logTypeCode: v })}
          options={codes.logTypes.map((l) => ({ value: l.logTypeCode, label: l.name }))} />
        <SelectField id="r-ps" label="파싱 상태" value={input.parseStatus} width={120} onChange={(v) => setInput({ ...input, parseStatus: v })}
          options={Object.entries(PARSE_STATUS).map(([k, v]) => ({ value: k, label: v.label }))} />
        <div className="field" style={{ width: 200 }}>
          <label htmlFor="r-kw">원문 검색어</label>
          <input id="r-kw" value={input.keyword} onChange={(e) => setInput({ ...input, keyword: e.target.value })} placeholder="예: Failed password" />
        </div>
        <button type="submit" className="btn pri">검색</button>
        <button type="button" className="btn" onClick={() => { setInput(RAW_FILTER); setFilter(RAW_FILTER); setPage(0); }}>초기화</button>
      </form>

      {canWrite && (
        <div className="row" style={{ alignItems: 'center' }}>
          <SelectField id="r-cat" label="분석 카테고리 (파싱 규칙 범위)" value={category} width={240} all="전체 카테고리"
            onChange={setCategory} options={codes.categories.map((c) => ({ value: c.code, label: c.name }))} />
          <button type="button" className="btn" disabled={checked.size === 0} onClick={() => parseSelected([...checked])}>
            선택한 로그 파싱 ({checked.size})
          </button>
          <span className="hint">파싱 대기 · 실패 로그만 선택할 수 있습니다. 수집된 로그는 수집 직후 자동으로 파싱됩니다.</span>
        </div>
      )}
      <ErrorBox error={error} />
      <Notice message={notice} />

      <div className="split">
        <div className="card flush grow">
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  {canWrite && <th><span className="sr-only">선택</span></th>}
                  <th>수집 시각</th><th>수집 대상</th><th>유형</th><th>파싱</th>{col('raw_preview') && <th>원문</th>}
                </tr>
              </thead>
              <tbody>
                {data.content.length === 0 && <tr><td colSpan={6} className="empty">조건에 맞는 원본 로그가 없습니다.</td></tr>}
                {data.content.map((r) => (
                  <tr key={r.rawLogId} className={`click ${r.rawLogId === selectedId ? 'sel' : ''}`} onClick={() => setSelectedId(r.rawLogId)}>
                    {canWrite && (
                      <td onClick={(e) => e.stopPropagation()}>
                        <input type="checkbox" aria-label={`로그 ${r.rawLogId} 선택`} disabled={r.parseStatus === 'SUCCESS'}
                          checked={checked.has(r.rawLogId)} onChange={() => toggle(r.rawLogId)} />
                      </td>
                    )}
                    <td className="mono">{formatDateTime(r.receivedAt)}</td>
                    <td>{r.targetName}</td>
                    <td>{r.logTypeName}</td>
                    <td><Badge cls={PARSE_STATUS[r.parseStatus].cls}>{PARSE_STATUS[r.parseStatus].label}</Badge></td>
                    {col('raw_preview') && <td className="mono ellipsis" style={{ fontSize: 12, maxWidth: 420 }} title={r.preview}>{r.preview}</td>}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
        <div className="card side-card stack" style={{ gap: 14 }}>
          <h2 style={{ margin: 0 }}>로그 상세</h2>
          {!detail && <div className="muted">왼쪽 목록에서 로그를 선택하세요.</div>}
          {detail && (
            <>
              <div className="kv">
                <span className="muted">수집 시각</span><span className="mono">{formatDateTime(detail.receivedAt)}</span>
                <span className="muted">수집 대상</span><span>{detail.targetName} <span className="muted mono">({detail.targetIp})</span></span>
                <span className="muted">송신 IP</span><span className="mono">{detail.senderIp ?? '-'}</span>
                <span className="muted">수집 방식</span><span>{detail.triggerType === 'MANUAL' ? `파일 업로드 ${detail.fileName ?? ''}` : detail.collectMethod}</span>
                <span className="muted">로그 유형</span><span>{detail.logTypeName}</span>
                <span className="muted">파싱</span>
                <span>
                  <Badge cls={PARSE_STATUS[detail.parseStatus].cls}>{PARSE_STATUS[detail.parseStatus].label}</Badge>
                  {detail.eventId && <> · <button type="button" className="linkish" onClick={() => onOpenEvent(detail.eventId)}>정규화 이벤트 보기</button></>}
                </span>
              </div>
              <div className="field">
                <label>로그 원문 (가공 전)</label>
                <pre className="code">{detail.raw}</pre>
              </div>
              <div className="field">
                <label>파싱 시도 이력</label>
                {detail.parseAttempts.length === 0 && <div className="muted">아직 파싱하지 않았습니다.</div>}
                {detail.parseAttempts.map((a) => (
                  <div key={a.parseResultId} style={{ fontSize: 13 }}>
                    {a.attemptNo}회차 · <Badge cls={a.status === 'SUCCESS' ? 'ok' : 'crit'}>{a.status === 'SUCCESS' ? '성공' : '실패'}</Badge>{' '}
                    <span className="muted">{a.parseRuleName ?? '규칙 없음'} · {formatDateTime(a.createdAt)}</span>
                    {a.failReason && <div className="mono" style={{ fontSize: 12, color: 'var(--crit)' }}>{a.failReason}</div>}
                  </div>
                ))}
              </div>
              {canWrite && detail.parseStatus !== 'SUCCESS' && (
                <div className="actions">
                  <button type="button" className="btn" onClick={() => parseSelected([detail.rawLogId])}>다시 파싱</button>
                </div>
              )}
            </>
          )}
        </div>
      </div>
      <Pager page={page} size={50} total={data.totalElements} onChange={setPage} />
    </>
  );
}

// ───────────── 정규화 이벤트 (No 64–73) ─────────────

const EVENT_FILTER = { from: '', to: '', eventTypeCode: '', logTypeCode: '', sourceIp: '', severity: '', userAccount: '' };

function EventsTab({ codes, initialId }) {
  const col = useColumns();
  const [input, setInput] = useState(EVENT_FILTER);
  const [filter, setFilter] = useState(EVENT_FILTER);
  const [page, setPage] = useState(0);
  const [data, setData] = useState({ content: [], totalElements: 0 });
  const [selectedId, setSelectedId] = useState(initialId);
  const [detail, setDetail] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    api.events({ ...filter, page, size: 50 }).then(setData).catch((e) => setError(e.message));
  }, [filter, page]);

  useEffect(() => {
    if (selectedId == null) return setDetail(null);
    let alive = true;
    api.event(selectedId).then((d) => alive && setDetail(d)).catch((e) => alive && setError(e.message));
    return () => { alive = false; };
  }, [selectedId]);

  const search = (e) => {
    e.preventDefault();
    setError(null);
    setPage(0);
    setFilter(input);
  };

  return (
    <>
      <form className="row" onSubmit={search} aria-label="정규화 이벤트 검색">
        <DateRange value={input} onChange={setInput} idPrefix="e" />
        <SelectField id="e-et" label="이벤트 유형" value={input.eventTypeCode} width={180} onChange={(v) => setInput({ ...input, eventTypeCode: v })}
          options={codes.eventTypes.map((t) => ({ value: t.eventTypeCode, label: `${t.name} (${t.eventTypeCode})` }))} />
        <div className="field" style={{ width: 170 }}>
          <label htmlFor="e-ip">출발지 IP · 대역</label>
          <input id="e-ip" className="mono" value={input.sourceIp} placeholder="203.0.113.47" onChange={(e) => setInput({ ...input, sourceIp: e.target.value })} />
        </div>
        <div className="field" style={{ width: 130 }}>
          <label htmlFor="e-user">사용자 계정</label>
          <input id="e-user" value={input.userAccount} onChange={(e) => setInput({ ...input, userAccount: e.target.value })} />
        </div>
        <SelectField id="e-sev" label="위험 등급" value={input.severity} width={120} onChange={(v) => setInput({ ...input, severity: v })}
          options={SEVERITIES.map((s) => ({ value: s, label: severityLabel(s) }))} />
        <button type="submit" className="btn pri">검색</button>
        <button type="button" className="btn" onClick={() => { setInput(EVENT_FILTER); setFilter(EVENT_FILTER); setPage(0); }}>초기화</button>
      </form>
      <ErrorBox error={error} />
      <div className="split">
        <div className="card flush grow">
          <div className="scroll">
            <table>
              <thead>
                <tr><th>발생 시각</th><th>이벤트 유형</th><th>분류</th>{col('source_ip') && <th>출발지 IP</th>}
                  {col('user_account') && <th>계정</th>}<th>호스트</th><th>등급</th></tr>
              </thead>
              <tbody>
                {data.content.length === 0 && <tr><td colSpan={7} className="empty">조건에 맞는 이벤트가 없습니다.</td></tr>}
                {data.content.map((e) => (
                  <tr key={e.eventId} className={`click ${e.eventId === selectedId ? 'sel' : ''}`} onClick={() => setSelectedId(e.eventId)}>
                    <td className="mono">{formatDateTime(e.eventTime)}</td>
                    <td>{e.eventTypeName ?? e.eventTypeCode}</td>
                    <td>{e.logTypeName}</td>
                    {col('source_ip') && <td className="mono">{e.sourceIp ?? '-'}</td>}
                    {col('user_account') && <td>{e.userAccount ?? '-'}</td>}
                    <td>{e.hostName}</td>
                    <td><SeverityBadge value={e.severity} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
        <div className="card side-card stack" style={{ gap: 14 }}>
          <h2 style={{ margin: 0 }}>이벤트 상세</h2>
          {!detail && <div className="muted">왼쪽 목록에서 이벤트를 선택하세요.</div>}
          {detail && (
            <>
              <div className="kv">
                <span className="muted">발생 시각</span><span className="mono">{formatDateTime(detail.eventTime)}</span>
                <span className="muted">이벤트 유형</span><span>{detail.eventTypeName} <span className="muted mono">{detail.eventTypeCode}</span></span>
                <span className="muted">분류</span><span>{detail.logTypeName}</span>
                <span className="muted">출발지 IP</span><span className="mono">{detail.sourceIp ?? '-'}</span>
                <span className="muted">목적지</span><span className="mono">{detail.destIp ?? '-'}{detail.destPort ? `:${detail.destPort}` : ''}</span>
                <span className="muted">사용자 계정</span><span>{detail.userAccount ?? '-'}</span>
                <span className="muted">호스트</span><span>{detail.hostName} <span className="muted">({detail.targetName})</span></span>
                <span className="muted">위험 등급</span><span><SeverityBadge value={detail.severity} /></span>
                <span className="muted">파싱 규칙</span><span>{detail.parseRule ? `${detail.parseRule.name} · ${detail.parseRule.categoryName}` : '-'}</span>
                <span className="muted">관련 위협</span>
                <span>
                  {detail.threats.length === 0 ? '-' : detail.threats.map((t) => (
                    <Link key={t.threatId} to={`/analysis?threat=${t.threatId}`} style={{ marginRight: 8 }}>{t.threatNo}</Link>
                  ))}
                </span>
              </div>
              {/* 원본 로그와 정규화 결과를 나란히 비교 (No 73) */}
              <div className="field">
                <label>원본 로그</label>
                <pre className="code">{detail.raw ?? '(보관 기간이 지나 삭제됨)'}</pre>
              </div>
              <div className="field">
                <label>정규화 결과 (공통 형식 JSON)</label>
                <pre className="code">{JSON.stringify(detail.normalized, null, 2)}</pre>
              </div>
            </>
          )}
        </div>
      </div>
      <Pager page={page} size={50} total={data.totalElements} onChange={setPage} />
    </>
  );
}

// ───────────── 파싱 결과 · 오류 (No 79–80, 84–85 · LG_01_05) ─────────────

function ParseTab() {
  const { canWrite } = usePermissions();
  const [mode, setMode] = useState('failures');
  const [page, setPage] = useState(0);
  const [summary, setSummary] = useState(null);
  const [data, setData] = useState({ content: [], totalElements: 0 });
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    api.parseSummary({}).then(setSummary).catch((e) => setError(e.message));
    const params = mode === 'failures' ? { failures: true } : mode === 'all' ? {} : { status: mode };
    api.parseResults({ ...params, page, size: 50 }).then(setData).catch((e) => setError(e.message));
  }, [mode, page]);
  useEffect(load, [load]);

  const retryAll = async () => {
    setBusy(true);
    setError(null);
    try {
      const r = await api.runParse({});
      setNotice(`실패 로그 ${r.total}건 다시 파싱 — 성공 ${r.success} · 실패 ${r.fail}`);
      load();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      {summary && (
        <div className="stats">
          <Stat label="원본 로그" value={summary.total} />
          <Stat label="파싱 성공" value={summary.success} tone="ok" />
          <Stat label="파싱 실패" value={summary.fail} tone={summary.fail ? 'crit' : undefined} />
          <Stat label="파싱 대기" value={summary.pending} />
          <Stat label="재시도 후 성공" value={summary.retriedSuccess} />
        </div>
      )}
      <div className="toolbar">
        <div className="row" role="group" aria-label="결과 필터">
          {[['failures', '파싱 실패 로그'], ['all', '전체 시도'], ['SUCCESS', '성공'], ['FAIL', '실패 시도']].map(([k, label]) => (
            <button key={k} type="button" className={`chip ${mode === k ? 'on' : ''}`} aria-pressed={mode === k}
              onClick={() => { setMode(k); setPage(0); }}>{label}</button>
          ))}
        </div>
        {canWrite && <button type="button" className="btn" disabled={busy || !summary?.fail} onClick={retryAll}>실패 로그 전체 다시 파싱</button>}
      </div>
      <ErrorBox error={error} />
      <Notice message={notice} />
      <div className="card flush">
        <div className="scroll">
          <table>
            <thead><tr><th>처리 시각</th><th>회차</th><th>결과</th><th>수집 대상</th><th>적용 규칙</th><th>실패 사유</th><th>원문</th></tr></thead>
            <tbody>
              {data.content.length === 0 && <tr><td colSpan={7} className="empty">해당하는 파싱 결과가 없습니다.</td></tr>}
              {data.content.map((r) => (
                <tr key={r.parseResultId}>
                  <td className="mono">{formatDateTime(r.createdAt)}</td>
                  <td className="num">{r.attemptNo}</td>
                  <td><Badge cls={r.status === 'SUCCESS' ? 'ok' : 'crit'}>{r.status === 'SUCCESS' ? '성공' : '실패'}</Badge></td>
                  <td>{r.targetName}</td>
                  <td>{r.parseRuleName ?? '-'}</td>
                  <td className="wrap" style={{ fontSize: 12, minWidth: 180 }}>{r.failReason ?? '-'}</td>
                  <td className="mono ellipsis" style={{ fontSize: 12, maxWidth: 360 }} title={r.preview}>{r.preview}</td>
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

// ───────────── 파싱 규칙 (No 74–78) ─────────────

function RulesTab() {
  const [rules, setRules] = useState([]);
  const [error, setError] = useState(null);
  const [open, setOpen] = useState(null);
  useEffect(() => {
    api.parseRules().then(setRules).catch((e) => setError(e.message));
  }, []);
  return (
    <>
      <ErrorBox error={error} />
      <div className="hint">활성 규칙을 우선순위(작을수록 먼저) 순서로 형식 식별 패턴과 비교해, 처음 일치한 규칙으로 필드를 추출합니다.</div>
      <div className="card flush">
        <div className="scroll">
          <table>
            <thead><tr><th className="num">우선순위</th><th>규칙명</th><th>분석 카테고리</th><th>로그 유형</th><th>이벤트 유형</th>
              <th className="num">적용 건수</th><th>사용</th><th><span className="sr-only">패턴</span></th></tr></thead>
            <tbody>
              {rules.map((r) => (
                <Fragment key={r.parseRuleId}>
                  <tr>
                    <td className="num">{r.priority}</td>
                    <td style={{ fontWeight: 600 }}>{r.name}</td>
                    <td>{r.categoryName}</td>
                    <td>{r.logTypeCode}</td>
                    <td className="mono">{r.eventTypeCode ?? '(원문에서 판별)'}</td>
                    <td className="num">{r.appliedCount.toLocaleString()}</td>
                    <td>{r.active ? <Badge cls="ok">사용</Badge> : <Badge>중지</Badge>}</td>
                    <td><button type="button" className="btn sm" onClick={() => setOpen(open === r.parseRuleId ? null : r.parseRuleId)}>
                      {open === r.parseRuleId ? '닫기' : '패턴'}</button></td>
                  </tr>
                  {open === r.parseRuleId && (
                    <tr>
                      <td colSpan={8} className="wrap">
                        <div className="kv" style={{ gridTemplateColumns: '120px minmax(0,1fr)' }}>
                          <span className="muted">형식 식별</span><code className="mono">{r.matchPattern}</code>
                          <span className="muted">필드 추출</span><code className="mono">{r.extractPattern}</code>
                          <span className="muted">표준 필드 매핑</span><code className="mono">{JSON.stringify(r.fieldMapping)}</code>
                          <span className="muted">시간 형식</span><code className="mono">{r.timeFormat ?? '-'}</code>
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
    </>
  );
}
