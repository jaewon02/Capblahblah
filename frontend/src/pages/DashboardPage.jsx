import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../api.js';
import { useAuth } from '../auth.jsx';
import { TrendChart, SeverityRatio } from '../components/charts.jsx';
import { Bars, ErrorBox, Modal, PageHead, SeverityBadge, Stat } from '../components/common.jsx';
import { ALERT_STATUS, SEVERITIES, formatDateTime, formatTime, severityLabel } from '../format.js';

const PERIODS = [
  { value: '1H', label: '1시간' },
  { value: '24H', label: '24시간' },
  { value: '7D', label: '7일' },
];

// user_preference.dashboard_widgets 키 (No 185–186)
const WIDGETS = [
  { key: 'collect_stats', label: '로그 수집 현황' },
  { key: 'event_stats', label: '이벤트 현황' },
  { key: 'trend', label: '이벤트 추이' },
  { key: 'severity_ratio', label: '위험 등급 분포' },
  { key: 'attack_type_top5', label: '공격 유형 TOP 5' },
  { key: 'attack_ip_top5', label: '주요 공격 IP TOP 5' },
  { key: 'recent_threats', label: '최근 탐지 이벤트' },
  { key: 'alerts', label: '경보 현황' },
];

const REFRESH_MS = 30000;

/** 통합 대시보드 (No 153–186) */
export default function DashboardPage() {
  const { prefs, savePrefs } = useAuth();
  const [period, setPeriod] = useState(null);
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [editing, setEditing] = useState(false);

  useEffect(() => {
    if (prefs && period === null) setPeriod(prefs.dashboardPeriod);
  }, [prefs, period]);

  const load = useCallback((background = false) => {
    if (!period) return;
    api.dashboard(period, { background })
      .then((d) => { setData(d); setError(null); })
      .catch((e) => setError(e.message));
  }, [period]);

  useEffect(() => {
    load();
    const t = setInterval(() => load(true), REFRESH_MS); // 화면 자동 갱신은 세션 활동으로 보지 않음
    return () => clearInterval(t);
  }, [load]);

  // 조회 기간 선택 → 모든 위젯 갱신 + 내 설정으로 저장 (No 184)
  const changePeriod = (p) => {
    setPeriod(p);
    savePrefs({ dashboardPeriod: p }).catch((e) => setError(e.message));
  };

  const show = (key) => prefs?.dashboardWidgets?.[key] !== false;

  return (
    <>
      <PageHead title="대시보드"
        sub={data ? `${formatDateTime(data.from)} ~ ${formatDateTime(data.to)} · 30초마다 자동 갱신` : '불러오는 중…'}>
        <div className="row" role="group" aria-label="조회 기간">
          {PERIODS.map((p) => (
            <button key={p.value} type="button" className={`chip ${period === p.value ? 'on' : ''}`}
              aria-pressed={period === p.value} onClick={() => changePeriod(p.value)}>{p.label}</button>
          ))}
        </div>
        <button type="button" className="btn" onClick={() => setEditing(true)}>화면 구성</button>
      </PageHead>

      <ErrorBox error={error} />

      {data && (
        <>
          {(show('collect_stats') || show('event_stats') || show('alerts')) && (
            <div className="stats">
              {show('collect_stats') && <Stat label="수집 로그" value={data.collect.total} />}
              {show('event_stats') && <Stat label="보안 이벤트" value={data.events.total} />}
              {show('event_stats') && SEVERITIES.slice(0, 3).map((s) => (
                <Stat key={s} label={`${severityLabel(s)} 이벤트`}
                  value={data.events.bySeverity.find((x) => x.severity === s)?.count ?? 0}
                  tone={{ CRITICAL: 'crit', HIGH: 'high', MEDIUM: 'med' }[s]} />
              ))}
              {show('alerts') && <Stat label="미확인 경보" value={data.alerts.unackedCount} tone={data.alerts.unackedCount ? 'crit' : undefined} />}
            </div>
          )}

          {show('trend') && (
            <div className="grid wide">
              <div className="card">
                <h2>시간대별 이벤트 (최근 {data.hourlyTrend.length}시간)</h2>
                <TrendChart series={data.hourlyTrend} labelEvery={data.hourlyTrend.length > 24 ? 24 : 3} title="시간대별 이벤트 그래프" />
              </div>
              <div className="card">
                <h2>일자별 이벤트 (최근 7일)</h2>
                <TrendChart series={data.dailyTrend} title="일자별 이벤트 그래프" />
              </div>
            </div>
          )}

          <div className="grid">
            {show('collect_stats') && (
              <div className="card">
                <div className="card-head"><h2>수집 대상별 로그 건수</h2><Link to="/collect">수집 관리</Link></div>
                <Bars items={data.collect.byTarget.map((t) => ({ label: t.name, value: t.count }))}
                  empty="조회 기간에 수집된 로그가 없습니다." />
              </div>
            )}
            {show('event_stats') && (
              <div className="card">
                <h2>위험 등급별 이벤트 건수</h2>
                <Bars items={data.events.bySeverity.map((s) => ({
                  label: severityLabel(s.severity), value: s.count, color: `var(--${{ CRITICAL: 'crit', HIGH: 'high', MEDIUM: 'med', LOW: 'low', INFO: 'info' }[s.severity]})`,
                }))} />
                <div className="hint" style={{ marginTop: 10 }}>위험 등급 미부여 이벤트 {data.events.unrated.toLocaleString()}건</div>
              </div>
            )}
            {show('severity_ratio') && (
              <div className="card">
                <h2>위험 등급 분포</h2>
                <SeverityRatio counts={data.events.bySeverity} />
              </div>
            )}
            {show('attack_type_top5') && (
              <div className="card">
                <h2>공격 유형 TOP 5</h2>
                <Bars items={data.attackTypeTop5.map((a) => ({ label: a.attackType, value: a.count }))}
                  empty="조회 기간에 공격 유형 이벤트가 없습니다." />
              </div>
            )}
            {show('attack_ip_top5') && (
              <div className="card">
                <h2>주요 공격 IP TOP 5</h2>
                <Bars mono items={data.attackIpTop5.map((a) => ({ label: a.ip, value: a.count }))}
                  empty="조회 기간에 공격 IP 가 없습니다." />
              </div>
            )}
          </div>

          <div className="grid wide">
            {show('recent_threats') && (
              <div className="card flush">
                <div className="card-head" style={{ padding: '12px 20px 0' }}>
                  <h2>최근 탐지 이벤트</h2><Link to="/analysis">분석으로</Link>
                </div>
                <div className="scroll">
                  <table>
                    <thead><tr><th>탐지 시각</th><th>규칙</th><th>대상</th><th>등급</th></tr></thead>
                    <tbody>
                      {data.recentThreats.length === 0 && <tr><td colSpan={4} className="empty">조회 기간에 탐지된 위협이 없습니다.</td></tr>}
                      {data.recentThreats.map((t) => (
                        <tr key={t.threatId}>
                          <td className="mono">{formatTime(t.detectedAt)}</td>
                          <td><Link to={`/analysis?threat=${t.threatId}`}>{t.ruleName}</Link></td>
                          <td className="mono">{t.groupKey ?? '-'}</td>
                          <td><SeverityBadge value={t.severity} /></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
            {show('alerts') && (
              <div className="card flush">
                <div className="card-head" style={{ padding: '12px 20px 0' }}>
                  <h2>실시간 경보 <span className="muted" style={{ fontWeight: 400 }}>· 미확인 {data.alerts.unackedCount}건</span></h2>
                  <Link to="/alerts">경보 관리</Link>
                </div>
                <div className="scroll">
                  <table>
                    <thead><tr><th>경보</th><th>발생 시각</th><th>등급</th><th>상태</th></tr></thead>
                    <tbody>
                      {data.alerts.recent.length === 0 && <tr><td colSpan={4} className="empty">조회 기간에 발생한 경보가 없습니다.</td></tr>}
                      {data.alerts.recent.map((a) => (
                        <tr key={a.alertId} className={a.falsePositive ? 'fp' : ''}>
                          <td className="wrap" style={{ minWidth: 200 }}>
                            <span className="mono">{a.alertNo}</span> <span className="muted">{a.title}</span>
                          </td>
                          <td className="mono">{formatTime(a.createdAt)}</td>
                          <td><SeverityBadge value={a.severity} /></td>
                          <td><span className={`b ${ALERT_STATUS[a.status].cls}`}>{ALERT_STATUS[a.status].label}</span></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        </>
      )}

      {editing && <WidgetSettings prefs={prefs} onSave={savePrefs} onClose={() => setEditing(false)} />}
    </>
  );
}

/** 화면 구성: 위젯 표시 및 숨김 (No 185–186) */
function WidgetSettings({ prefs, onSave, onClose }) {
  const [widgets, setWidgets] = useState({ ...prefs.dashboardWidgets });
  const [error, setError] = useState(null);
  const save = async () => {
    try {
      await onSave({ dashboardWidgets: widgets });
      onClose();
    } catch (e) {
      setError(e.message);
    }
  };
  return (
    <Modal title="화면 구성" onClose={onClose} width={420}>
      <ErrorBox error={error} />
      <div className="stack" style={{ gap: 4 }}>
        {WIDGETS.map((w) => (
          <label key={w.key} className="check">
            <input type="checkbox" checked={widgets[w.key] !== false}
              onChange={(e) => setWidgets({ ...widgets, [w.key]: e.target.checked })} />
            {w.label}
          </label>
        ))}
      </div>
      <div className="actions">
        <button type="button" className="btn" onClick={onClose}>취소</button>
        <button type="button" className="btn pri" onClick={save}>저장</button>
      </div>
    </Modal>
  );
}
