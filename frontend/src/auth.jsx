import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { api } from './api.js';

// 로그인 사용자 · 화면 설정(테마 · 목록 표시 항목)을 화면 전체에 제공
const AuthContext = createContext(null);

export function applyTheme(theme) {
  document.documentElement.dataset.theme = (theme || 'DARK').toLowerCase();
}

export function AuthProvider({ children }) {
  const [user, setUser] = useState(undefined); // undefined = 확인 중, null = 로그인 안 됨
  const [prefs, setPrefs] = useState(null);
  const [notice, setNotice] = useState(null);  // 로그인 화면에 보여줄 안내 (세션 만료 등)

  const loadPrefs = useCallback(() => {
    api.preferences().then((p) => {
      setPrefs(p);
      applyTheme(p.theme);
    }).catch(() => {});
  }, []);

  useEffect(() => {
    api.me().then((u) => {
      setUser(u);
      loadPrefs();
    }).catch(() => setUser(null));
  }, [loadPrefs]);

  // 어느 API 든 401 이면 로그인 화면으로 (세션 만료 · 다른 곳에서 로그아웃)
  useEffect(() => {
    const onUnauthorized = (e) => {
      setUser((cur) => {
        if (cur) setNotice(e.detail);
        return null;
      });
    };
    window.addEventListener('siem:unauthorized', onUnauthorized);
    return () => window.removeEventListener('siem:unauthorized', onUnauthorized);
  }, []);

  const login = async (loginId, password) => {
    const u = await api.login(loginId, password);
    setNotice(null);
    setUser(u);
    loadPrefs();
    return u;
  };

  const logout = async () => {
    try {
      await api.logout();
    } finally {
      setUser(null);
      setNotice('로그아웃되었습니다.');
    }
  };

  const savePrefs = async (patch) => {
    const p = await api.savePreferences(patch);
    setPrefs(p);
    applyTheme(p.theme);
    return p;
  };

  const value = { user, setUser, prefs, savePrefs, login, logout, notice };
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  return useContext(AuthContext);
}

/** 역할 권한 (코드 정의: ADMIN 설정 변경 · 재정의 승인 / ANALYST 경보 처리 · 재정의 요청 / VIEWER 조회 전용) */
export function usePermissions() {
  const { user } = useAuth();
  const role = user?.role;
  return {
    isAdmin: role === 'ADMIN',
    canWrite: role === 'ADMIN' || role === 'ANALYST',
  };
}

/** 목록 표시 항목 설정 (No 217–218). 설정이 없으면 모두 표시 */
export function useColumns() {
  const { prefs } = useAuth();
  return (key) => prefs?.listColumns?.[key] !== false;
}
