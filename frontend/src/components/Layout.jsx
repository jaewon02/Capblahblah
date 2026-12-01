import { useEffect, useState } from 'react';
import { Link, NavLink, Navigate, Outlet, useLocation } from 'react-router-dom';
import { api } from '../api.js';
import { useAuth } from '../auth.jsx';
import { ROLE_LABEL } from '../format.js';

const MENU = [
  { to: '/dashboard', label: '대시보드' },
  { to: '/collect', label: '로그 수집 관리' },
  { to: '/logs', label: '로그 조회 · 파싱' },
  { to: '/analysis', label: '로그 분석 · 위험 등급' },
  { to: '/rules', label: '위협 탐지 규칙' },
  { to: '/alerts', label: '경보 관리' },
  { to: '/reports', label: '보고서' },
  { to: '/settings', label: '시스템 설정' },
];

/** 로그인 후 화면 틀. 로그인하지 않았으면 로그인 화면으로 (No 14: 유효하지 않은 세션은 로그인 화면) */
export default function Layout() {
  const { user } = useAuth();
  const location = useLocation();
  if (user === undefined) return <div className="login-wrap muted">불러오는 중…</div>;
  if (user === null) return <Navigate to="/login" replace state={{ from: location.pathname }} />;

  return (
    <div className="shell">
      <aside className="side">
        <div className="brand">
          <div className="brand-icon">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" strokeWidth="2"
              strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9" />
              <path d="M10.3 21a1.94 1.94 0 0 0 3.4 0" />
            </svg>
          </div>
          <div>
            <div style={{ fontWeight: 700, fontSize: 16 }}>경보기</div>
            <div className="muted" style={{ fontSize: 12 }}>SIEM 관리자</div>
          </div>
        </div>
        <nav className="nav" aria-label="주 메뉴">
          {MENU.map((m) => (
            <NavLink key={m.to} to={m.to} className={({ isActive }) => (isActive ? 'on' : '')}>
              {m.label}
            </NavLink>
          ))}
        </nav>
        <SessionBox />
      </aside>
      <main className="main">
        <Outlet />
      </main>
    </div>
  );
}

/** 사용자 · 남은 세션 시간 · 로그아웃 (No 9–16) */
function SessionBox() {
  const { user, setUser, logout } = useAuth();
  const location = useLocation();
  const [now, setNow] = useState(Date.now());

  // 화면 이동 시(=활동) 세션 만료 시각을 다시 받는다
  useEffect(() => {
    const t = setTimeout(() => api.me({ background: true }).then(setUser).catch(() => {}), 800);
    return () => clearTimeout(t);
  }, [location.pathname, setUser]);

  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);

  const left = Math.max(0, Math.floor((new Date(user.expiresAt).getTime() - now) / 1000));

  // 만료 시각이 지나면 서버에 확인 → 401 이면 로그인 화면으로 안내 (No 16)
  useEffect(() => {
    if (left === 0) api.me({ background: true }).then(setUser).catch(() => {});
  }, [left, setUser]);

  const mm = String(Math.floor(left / 60)).padStart(2, '0');
  const ss = String(left % 60).padStart(2, '0');
  return (
    <div className="side-foot">
      <div style={{ fontSize: 13, fontWeight: 600 }}>
        {user.displayName} <span className="muted" style={{ fontWeight: 400 }}>({user.loginId})</span>
      </div>
      <div className="muted" style={{ fontSize: 12 }}>{ROLE_LABEL[user.role] ?? user.role}</div>
      <div className="muted" style={{ fontSize: 12 }} aria-live="off">
        세션 만료까지 <span className="mono" style={{ color: left < 120 ? 'var(--high)' : undefined }}>{mm}:{ss}</span>
      </div>
      <div className="row" style={{ gap: 12 }}>
        <Link to="/account" style={{ fontSize: 13 }}>비밀번호 변경</Link>
        <button type="button" className="linkish" style={{ fontSize: 13 }} onClick={logout}>로그아웃</button>
      </div>
    </div>
  );
}
