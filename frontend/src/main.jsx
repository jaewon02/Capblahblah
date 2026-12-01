import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider } from './auth.jsx';
import Layout from './components/Layout.jsx';
import LoginPage from './pages/LoginPage.jsx';
import AccountPage from './pages/AccountPage.jsx';
import DashboardPage from './pages/DashboardPage.jsx';
import CollectPage from './pages/CollectPage.jsx';
import LogsPage from './pages/LogsPage.jsx';
import AnalysisPage from './pages/AnalysisPage.jsx';
import RulesPage from './pages/RulesPage.jsx';
import AlertsPage from './pages/AlertsPage.jsx';
import ReportsPage from './pages/ReportsPage.jsx';
import SettingsPage from './pages/SettingsPage.jsx';
import './styles.css';

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <BrowserRouter>
      <AuthProvider>
        <Routes>
          {/* 1. 로그인 및 인증 */}
          <Route path="/login" element={<LoginPage />} />
          <Route element={<Layout />}>
            <Route index element={<Navigate to="/dashboard" replace />} />
            <Route path="/account" element={<AccountPage />} />
            {/* 6. 통합 대시보드 */}
            <Route path="/dashboard" element={<DashboardPage />} />
            {/* 2. 로그 수집 관리 */}
            <Route path="/collect" element={<CollectPage />} />
            {/* 3. 로그 조회 및 파싱 · 정규화 */}
            <Route path="/logs" element={<LogsPage />} />
            {/* 4. 로그 분석 및 위험 등급 관리 */}
            <Route path="/analysis" element={<AnalysisPage />} />
            {/* 5. 보안 위협 탐지 및 경보 관리 */}
            <Route path="/rules" element={<RulesPage />} />
            <Route path="/alerts" element={<AlertsPage />} />
            {/* 7. 보고서 관리 */}
            <Route path="/reports" element={<ReportsPage />} />
            {/* 8. 시스템 설정 */}
            <Route path="/settings" element={<SettingsPage />} />
            <Route path="*" element={<Navigate to="/dashboard" replace />} />
          </Route>
        </Routes>
      </AuthProvider>
    </BrowserRouter>
  </React.StrictMode>,
);
