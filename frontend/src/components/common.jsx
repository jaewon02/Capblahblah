import { useEffect } from 'react';
import { severityClass, severityLabel } from '../format.js';

export function SeverityBadge({ value }) {
  if (!value) return <span className="muted">-</span>;
  return <span className={`b ${severityClass(value)}`}>{severityLabel(value)}</span>;
}

export function Badge({ cls = 'info', children }) {
  return <span className={`b ${cls}`}>{children}</span>;
}

export function Switch({ on, onChange, disabled }) {
  return (
    <button type="button" className={`sw ${on ? 'on' : ''}`} aria-pressed={on} disabled={disabled}
      onClick={() => onChange(!on)}>
      <span className="track"><span className="knob" /></span>
      {on ? '활성' : '비활성'}
    </button>
  );
}

export function ErrorBox({ error }) {
  if (!error) return null;
  return <div className="error" role="alert">{error}</div>;
}

export function Notice({ message }) {
  if (!message) return null;
  return <div className="notice" role="status">{message}</div>;
}

export function PageHead({ title, sub, children }) {
  return (
    <header className="page-head">
      <div>
        <h1>{title}</h1>
        {sub && <div className="muted sub">{sub}</div>}
      </div>
      {children && <div className="row">{children}</div>}
    </header>
  );
}

/** 탭 목록: items = [{ key, label }] */
export function Tabs({ items, value, onChange, label }) {
  return (
    <div className="tabs" role="tablist" aria-label={label}>
      {items.map((t) => (
        <button key={t.key} type="button" role="tab" aria-selected={value === t.key}
          className={value === t.key ? 'on' : ''} onClick={() => onChange(t.key)}>
          {t.label}
        </button>
      ))}
    </div>
  );
}

/** 페이지 이동 (page 는 0부터) */
export function Pager({ page, size, total, onChange }) {
  const pages = Math.max(1, Math.ceil(total / size));
  if (total <= size) return null;
  return (
    <div className="pager">
      <button type="button" className="btn sm" disabled={page === 0} onClick={() => onChange(page - 1)}>이전</button>
      <span className="muted">{page + 1} / {pages} <span className="hint">(전체 {total.toLocaleString()}건)</span></span>
      <button type="button" className="btn sm" disabled={page + 1 >= pages} onClick={() => onChange(page + 1)}>다음</button>
    </div>
  );
}

/** 기간 입력 (KST 날짜, 종료일 포함) */
export function DateRange({ value, onChange, idPrefix = 'd' }) {
  return (
    <>
      <div className="field" style={{ width: 150 }}>
        <label htmlFor={`${idPrefix}-from`}>시작일</label>
        <input id={`${idPrefix}-from`} type="date" value={value.from}
          onChange={(e) => onChange({ ...value, from: e.target.value })} />
      </div>
      <div className="field" style={{ width: 150 }}>
        <label htmlFor={`${idPrefix}-to`}>종료일</label>
        <input id={`${idPrefix}-to`} type="date" value={value.to}
          onChange={(e) => onChange({ ...value, to: e.target.value })} />
      </div>
    </>
  );
}

/** 선택 목록 필드 */
export function SelectField({ id, label, value, onChange, options, all = '전체', width = 150 }) {
  return (
    <div className="field" style={{ width }}>
      <label htmlFor={id}>{label}</label>
      <select id={id} value={value} onChange={(e) => onChange(e.target.value)}>
        {all !== null && <option value="">{all}</option>}
        {options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
      </select>
    </div>
  );
}

/** 대화상자. Esc · 바깥 클릭으로 닫힘 */
export function Modal({ title, onClose, children, width }) {
  useEffect(() => {
    const onKey = (e) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);
  return (
    <div className="modal-back" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="card modal stack" role="dialog" aria-modal="true" aria-label={title} style={width ? { maxWidth: width } : undefined}>
        <div className="card-head" style={{ marginBottom: 0 }}>
          <h2>{title}</h2>
          <button type="button" className="btn ghost sm" onClick={onClose} aria-label="닫기">닫기</button>
        </div>
        {children}
      </div>
    </div>
  );
}

/** 막대 목록: items = [{ label, value }] */
export function Bars({ items, empty = '데이터가 없습니다.', format = (v) => v.toLocaleString(), mono = false }) {
  if (!items.length) return <div className="muted">{empty}</div>;
  const max = Math.max(...items.map((i) => i.value), 1);
  return (
    <div className="bars">
      {items.map((i) => (
        <div className="bar-row" key={i.label}>
          <span className={`ellipsis${mono ? ' mono' : ''}`} title={i.label} style={{ fontSize: mono ? 12.5 : 13 }}>{i.label}</span>
          <span className="track"><span className="fill" style={{ width: `${(i.value / max) * 100}%`, display: 'block', background: i.color }} /></span>
          <span className="v">{format(i.value)}</span>
        </div>
      ))}
    </div>
  );
}

export function Stat({ label, value, tone }) {
  return (
    <div className="stat">
      <span className="lbl">{label}</span>
      <span className="num" style={tone ? { color: `var(--${tone})` } : undefined}>
        {typeof value === 'number' ? value.toLocaleString() : value ?? '-'}
      </span>
    </div>
  );
}
