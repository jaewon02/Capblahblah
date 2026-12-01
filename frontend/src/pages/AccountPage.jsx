import { useState } from 'react';
import { api } from '../api.js';
import { useAuth } from '../auth.jsx';
import { ErrorBox, Notice, PageHead } from '../components/common.jsx';
import { formatDateTime } from '../format.js';

const EMPTY = { currentPassword: '', newPassword: '', confirmPassword: '' };

/** 비밀번호 변경 (No 17–22): 기존 비밀번호 확인 → 복잡성 검증 → 해시 저장 */
export default function AccountPage() {
  const { user } = useAuth();
  const [form, setForm] = useState(EMPTY);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [done, setDone] = useState(null);

  const mismatch = form.confirmPassword && form.newPassword !== form.confirmPassword;

  const submit = async (e) => {
    e.preventDefault();
    setError(null);
    setDone(null);
    setBusy(true);
    try {
      const res = await api.changePassword(form);
      setDone(res.message);
      setForm(EMPTY);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHead title="비밀번호 변경" sub={`${user.displayName} (${user.loginId}) · 마지막 변경 ${formatDateTime(user.passwordChangedAt)}`} />
      <form className="card stack" style={{ maxWidth: 480 }} onSubmit={submit}>
        <ErrorBox error={error} />
        <Notice message={done} />
        <div className="field">
          <label htmlFor="pw-cur">현재 비밀번호</label>
          <input id="pw-cur" type="password" autoComplete="current-password" value={form.currentPassword}
            onChange={(e) => setForm({ ...form, currentPassword: e.target.value })} />
        </div>
        <div className="field">
          <label htmlFor="pw-new">새 비밀번호</label>
          <input id="pw-new" type="password" autoComplete="new-password" value={form.newPassword}
            onChange={(e) => setForm({ ...form, newPassword: e.target.value })} />
          <span className="hint">최소 길이(시스템 설정, 기본 10자) 이상 · 영문 · 숫자 · 특수문자를 모두 포함</span>
        </div>
        <div className="field">
          <label htmlFor="pw-confirm">새 비밀번호 확인</label>
          <input id="pw-confirm" type="password" autoComplete="new-password" value={form.confirmPassword}
            aria-invalid={!!mismatch} onChange={(e) => setForm({ ...form, confirmPassword: e.target.value })} />
          {mismatch && <span className="hint" style={{ color: 'var(--crit)' }}>새 비밀번호와 다릅니다.</span>}
        </div>
        <div className="actions">
          <button type="submit" className="btn pri"
            disabled={busy || !form.currentPassword || !form.newPassword || !form.confirmPassword || mismatch}>
            변경
          </button>
        </div>
      </form>
    </>
  );
}
