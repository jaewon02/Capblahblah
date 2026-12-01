import { useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../auth.jsx';
import { ErrorBox } from '../components/common.jsx';

/** 로그인 (No 2–8): ID/PW 입력, 실패 원인은 구체적으로 알리지 않는다 */
export default function LoginPage() {
  const { user, login, notice } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [form, setForm] = useState({ loginId: '', password: '' });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  if (user) return <Navigate to={location.state?.from || '/dashboard'} replace />;

  const submit = async (e) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await login(form.loginId.trim(), form.password);
      navigate(location.state?.from || '/dashboard', { replace: true });
    } catch (err) {
      setError(err.message);
      setForm((f) => ({ ...f, password: '' }));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login-wrap">
      <form className="card login-card stack" onSubmit={submit} aria-label="로그인">
        <div className="brand" style={{ padding: 0, marginBottom: 8 }}>
          <div className="brand-icon">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" strokeWidth="2"
              strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9" />
              <path d="M10.3 21a1.94 1.94 0 0 0 3.4 0" />
            </svg>
          </div>
          <div>
            <div style={{ fontWeight: 700, fontSize: 18 }}>경보기</div>
            <div className="muted" style={{ fontSize: 12 }}>SIEM 관리자 로그인</div>
          </div>
        </div>
        {notice && !error && <div className="hint" role="status">{notice}</div>}
        <ErrorBox error={error} />
        <div className="field">
          <label htmlFor="login-id">아이디</label>
          <input id="login-id" autoComplete="username" autoFocus value={form.loginId} maxLength={50}
            onChange={(e) => setForm({ ...form, loginId: e.target.value })} />
        </div>
        <div className="field">
          <label htmlFor="login-pw">비밀번호</label>
          <input id="login-pw" type="password" autoComplete="current-password" value={form.password}
            onChange={(e) => setForm({ ...form, password: e.target.value })} />
        </div>
        <button type="submit" className="btn pri" disabled={busy || !form.loginId || !form.password}>
          {busy ? '확인 중…' : '로그인'}
        </button>
        <div className="hint">일정 횟수 이상 실패하면 잠시 로그인이 제한됩니다.</div>
      </form>
    </div>
  );
}
