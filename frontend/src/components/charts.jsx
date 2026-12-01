import { SEVERITIES, severityLabel } from '../format.js';

/**
 * 세로 막대 추이 그래프 (시간대별 · 일자별, No 164 · 166).
 * series = [{ label, count, rated }] — rated(위험 등급이 부여된 이벤트)는 막대 아래쪽에 다른 색으로 겹쳐 그린다.
 */
export function TrendChart({ series, height = 180, labelEvery = 1, title }) {
  const width = 640;
  const pad = { top: 12, right: 8, bottom: 26, left: 40 };
  const max = Math.max(1, ...series.map((s) => s.count));
  const niceMax = niceCeil(max);
  const innerW = width - pad.left - pad.right;
  const innerH = height - pad.top - pad.bottom;
  const slot = innerW / Math.max(series.length, 1);
  const barW = Math.max(2, Math.min(28, slot * 0.62));
  const y = (v) => pad.top + innerH - (v / niceMax) * innerH;
  const ticks = [0, niceMax / 2, niceMax];

  return (
    <figure style={{ margin: 0 }}>
      <svg viewBox={`0 0 ${width} ${height}`} width="100%" role="img" aria-label={title}
        style={{ display: 'block', overflow: 'visible' }}>
        {ticks.map((t) => (
          <g key={t}>
            <line x1={pad.left} x2={width - pad.right} y1={y(t)} y2={y(t)} stroke="var(--chart-grid)" />
            <text x={pad.left - 6} y={y(t) + 4} textAnchor="end" fontSize="11" fill="var(--muted)">
              {Math.round(t).toLocaleString()}
            </text>
          </g>
        ))}
        {series.map((s, i) => {
          const x = pad.left + i * slot + (slot - barW) / 2;
          return (
            <g key={s.label + i}>
              <title>{`${s.label}: ${s.count.toLocaleString()}건 (위험 등급 부여 ${s.rated.toLocaleString()}건)`}</title>
              <rect x={x} y={y(s.count)} width={barW} height={Math.max(0, y(0) - y(s.count))} rx="2" fill="var(--chart-1)" />
              {s.rated > 0 && (
                <rect x={x} y={y(s.rated)} width={barW} height={Math.max(1, y(0) - y(s.rated))} rx="2" fill="var(--chart-2)" />
              )}
              {i % labelEvery === 0 && (
                <text x={x + barW / 2} y={height - 8} textAnchor="middle" fontSize="11" fill="var(--muted)">{s.label}</text>
              )}
            </g>
          );
        })}
      </svg>
      <figcaption className="legend" style={{ marginTop: 6 }}>
        <span><i style={{ background: 'var(--chart-1)' }} />전체 이벤트</span>
        <span><i style={{ background: 'var(--chart-2)' }} />위험 등급 부여(탐지)</span>
      </figcaption>
    </figure>
  );
}

function niceCeil(v) {
  const p = 10 ** Math.floor(Math.log10(v));
  const n = v / p;
  return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p;
}

/** 위험 등급별 비율 막대 (No 169). counts = [{ severity, count }] */
export function SeverityRatio({ counts }) {
  const total = counts.reduce((a, c) => a + c.count, 0);
  if (!total) return <div className="muted">위험 등급이 부여된 이벤트가 없습니다.</div>;
  const ordered = SEVERITIES.map((s) => counts.find((c) => c.severity === s) || { severity: s, count: 0 });
  return (
    <div className="stack" style={{ gap: 10 }}>
      <div className="ratio" role="img"
        aria-label={ordered.map((c) => `${severityLabel(c.severity)} ${c.count}건`).join(', ')}>
        {ordered.filter((c) => c.count).map((c) => (
          <span key={c.severity} className={`sev-${c.severity}`} style={{ width: `${(c.count / total) * 100}%` }}
            title={`${severityLabel(c.severity)} ${c.count.toLocaleString()}건`} />
        ))}
      </div>
      <div className="legend">
        {ordered.map((c) => (
          <span key={c.severity}>
            <i className={`sev-${c.severity}`} />
            {severityLabel(c.severity)} {c.count.toLocaleString()} ({((c.count / total) * 100).toFixed(1)}%)
          </span>
        ))}
      </div>
    </div>
  );
}
