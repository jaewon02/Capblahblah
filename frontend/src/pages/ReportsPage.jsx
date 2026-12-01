import { useCallback, useEffect, useState } from 'react';
import { api, download } from '../api.js';
import { usePermissions } from '../auth.jsx';
import { Badge, ErrorBox, Notice, PageHead, Pager, SelectField } from '../components/common.jsx';
import { formatBytes, formatDateTime, shiftDate, todayIso } from '../format.js';

const KINDS = [
  { value: 'SECURITY_STATUS', label: '보안 현황 보고서', items: ['EVENT_STATS', 'TARGET_LOG_STATS'] },
  { value: 'THREAT_ANALYSIS', label: '위협 분석 보고서', items: ['SEVERITY_STATS', 'ATTACK_TYPE_STATS', 'TOP_IP'] },
];
const ITEMS = {
  EVENT_STATS: '기간별 보안 이벤트 통계',
  TARGET_LOG_STATS: '수집 대상별 로그 통계',
  SEVERITY_STATS: '등급별 위협 발생 현황',
  ATTACK_TYPE_STATS: '공격 유형별 발생 통계',
  TOP_IP: '공격 빈도 상위 IP',
};
const PERIODS = [
  { value: 'DAILY', label: '일간' },
  { value: 'WEEKLY', label: '주간 (시작일부터 7일)' },
  { value: 'MONTHLY', label: '월간 (시작일이 속한 달)' },
];
const STATUS = { RUNNING: { label: '생성 중', cls: 'low' }, DONE: { label: '완료', cls: 'ok' }, FAIL: { label: '실패', cls: 'crit' } };

/** 보고서 (No 187–212): 보안 현황 · 위협 분석 보고서 생성(PDF · CSV) · 이력 · 재다운로드 */
export default function ReportsPage() {
  const { canWrite } = usePermissions();
  const [form, setForm] = useState({
    reportKind: 'SECURITY_STATUS', periodType: 'DAILY', startDate: shiftDate(todayIso(), -1), fileFormat: 'PDF',
    items: KINDS[0].items,
  });
  const [page, setPage] = useState(0);
  const [data, setData] = useState({ content: [], totalElements: 0 });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);

  const load = useCallback(() => {
    api.reports({ page, size: 20 }).then(setData).catch((e) => setError(e.message));
  }, [page]);
  useEffect(load, [load]);

  const setKind = (kind) => setForm({ ...form, reportKind: kind, items: KINDS.find((k) => k.value === kind).items });
  const toggleItem = (item) => setForm((f) => ({
    ...f, items: f.items.includes(item) ? f.items.filter((i) => i !== item) : [...f.items, item],
  }));

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const r = await api.createReport(form);
      if (r.status === 'DONE') {
        setNotice(`${r.reportKindName} (${r.startDate} ~ ${r.endDate}, ${r.fileFormat}) 생성 완료`);
        await download(api.reportDownloadUrl(r.reportId));
      } else {
        setError('보고서 생성에 실패했습니다. 서버 로그를 확인하십시오.');
      }
      setPage(0);
      load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const redownload = async (r) => {
    setError(null);
    try {
      await download(api.reportDownloadUrl(r.reportId));
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <>
      <PageHead title="보고서" sub="기간 · 항목을 선택해 PDF 또는 CSV 로 생성 · 생성 이력에서 다시 내려받기" />
      <ErrorBox error={error} />
      <Notice message={notice} />
      <div className="split">
        <form className="card side-card stack" onSubmit={submit} aria-label="보고서 생성">
          <h2 style={{ margin: 0 }}>보고서 생성</h2>
          <fieldset disabled={!canWrite || busy} className="stack" style={{ border: 0, padding: 0, margin: 0 }}>
            <SelectField id="rp-kind" label="보고서 종류" value={form.reportKind} width="auto" all={null} onChange={setKind}
              options={KINDS.map((k) => ({ value: k.value, label: k.label }))} />
            <div className="grid2">
              <SelectField id="rp-period" label="기간 단위" value={form.periodType} width="auto" all={null}
                onChange={(v) => setForm({ ...form, periodType: v })} options={PERIODS} />
              <div className="field">
                <label htmlFor="rp-start">시작일</label>
                <input id="rp-start" type="date" value={form.startDate} onChange={(e) => setForm({ ...form, startDate: e.target.value })} />
              </div>
            </div>
            <div className="field">
              <label>포함할 항목</label>
              {Object.entries(ITEMS).map(([k, label]) => (
                <label key={k} className="check">
                  <input type="checkbox" checked={form.items.includes(k)} onChange={() => toggleItem(k)} /> {label}
                </label>
              ))}
            </div>
            <div className="field">
              <label>파일 형식</label>
              <div className="row">
                {['PDF', 'CSV'].map((f) => (
                  <label key={f} className="check">
                    <input type="radio" name="rp-format" checked={form.fileFormat === f} onChange={() => setForm({ ...form, fileFormat: f })} /> {f}
                  </label>
                ))}
              </div>
            </div>
            <div className="actions">
              <button type="submit" className="btn pri" disabled={!form.startDate || form.items.length === 0}>
                {busy ? '생성 중…' : '생성 · 내려받기'}
              </button>
            </div>
          </fieldset>
          {!canWrite && <div className="hint">조회 전용 계정은 보고서를 생성할 수 없습니다. 이력에서 내려받기는 가능합니다.</div>}
        </form>

        <div className="card flush grow">
          <div className="card-head" style={{ padding: '12px 20px 0' }}><h2>생성 이력</h2></div>
          <div className="scroll">
            <table>
              <thead><tr><th>생성 일시</th><th>보고서</th><th>기간</th><th>형식</th><th>상태</th><th>생성자</th><th><span className="sr-only">내려받기</span></th></tr></thead>
              <tbody>
                {data.content.length === 0 && <tr><td colSpan={7} className="empty">생성한 보고서가 없습니다.</td></tr>}
                {data.content.map((r) => (
                  <tr key={r.reportId}>
                    <td className="mono">{formatDateTime(r.createdAt)}</td>
                    <td className="wrap" style={{ minWidth: 180 }}>
                      <div>{r.reportKindName} <span className="muted">· {r.periodTypeName}</span></div>
                      <div className="muted" style={{ fontSize: 12 }}>{r.itemNames.join(', ')}</div>
                    </td>
                    <td className="mono">{r.startDate === r.endDate ? r.startDate : `${r.startDate} ~ ${r.endDate}`}</td>
                    <td>{r.fileFormat}{r.fileSize ? <div className="muted" style={{ fontSize: 12 }}>{formatBytes(r.fileSize)}</div> : null}</td>
                    <td><Badge cls={STATUS[r.status].cls}>{STATUS[r.status].label}</Badge></td>
                    <td>{r.createdByName ?? '-'}</td>
                    <td>
                      <button type="button" className="btn sm" disabled={r.status !== 'DONE'} onClick={() => redownload(r)}>내려받기</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pager page={page} size={20} total={data.totalElements} onChange={setPage} />
        </div>
      </div>
    </>
  );
}
