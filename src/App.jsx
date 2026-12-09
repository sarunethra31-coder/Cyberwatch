import React, { useEffect, useState } from 'react';
import {
  Activity,
  Layers,
  FileSearch,
  ShieldCheck,
  Bug,
  MailWarning,
  Lock,
  BookOpen,
  Sun,
  Moon,
  LogOut,
} from 'lucide-react';
import { AuthPage } from './pages/AuthPage.jsx';
import { OverviewPage } from './pages/OverviewPage.jsx';
import { SoftwarePage } from './pages/SoftwarePage.jsx';
import { LogAnalyzerPage } from './pages/LogAnalyzerPage.jsx';
import { TargetAuditPage } from './pages/TargetAuditPage.jsx';
import { VulnerabilitiesPage } from './pages/VulnerabilitiesPage.jsx';
import { PhishingPage } from './pages/PhishingPage.jsx';
import { ScopeAuditPage } from './pages/ScopeAuditPage.jsx';
import { DocsPage } from './pages/DocsPage.jsx';
import { apiRequest } from './utils/api.js';

const NAV_GROUPS = [
  {
    label: 'Operations',
    items: [
      { id: 'overview', label: 'Overview', icon: Activity },
      { id: 'software', label: 'My Software', icon: Layers },
      { id: 'logs', label: 'Log Analyzer', icon: FileSearch },
      { id: 'audit', label: 'Target & Header Audit', icon: ShieldCheck },
    ],
  },
  {
    label: 'Assessment',
    items: [
      { id: 'vulns', label: 'Vulnerability & CVSS', icon: Bug },
      { id: 'phishing', label: 'Phishing Analyzer', icon: MailWarning },
    ],
  },
  {
    label: 'Governance',
    items: [
      { id: 'scope', label: 'Scope & Audit Trail', icon: Lock },
      { id: 'docs', label: 'Architecture & Docs', icon: BookOpen },
    ],
  },
];

export default function App() {
  const [authState, setAuthState] = useState({ loading: true, user: null, session: null });
  const [activePage, setActivePage] = useState('overview');
  const [selectedLogProjectId, setSelectedLogProjectId] = useState('ALL');
  const [selectedAuditTarget, setSelectedAuditTarget] = useState('');
  const [theme, setTheme] = useState('light');
  const [serverOnline, setServerOnline] = useState(true);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  const refreshSession = async () => {
    try {
      const res = await apiRequest('/api/auth/me');
      setAuthState({
        loading: false,
        user: res.authenticated ? res.user : null,
        session: res.authenticated ? res.session : null,
      });
    } catch {
      setAuthState({ loading: false, user: null, session: null });
    }
  };

  useEffect(() => {
    refreshSession();
  }, []);

  useEffect(() => {
    apiRequest('/api/health')
      .then(() => setServerOnline(true))
      .catch(() => setServerOnline(false));
  }, [activePage]);

  const handleLogout = async () => {
    try {
      await apiRequest('/api/auth/logout', { method: 'POST' });
    } finally {
      setAuthState({ loading: false, user: null, session: null });
      setActivePage('overview');
    }
  };

  if (authState.loading) {
    return (
      <div className="auth-shell">
        <div className="card" style={{ padding: '20px 28px' }}>
          Restoring session...
        </div>
      </div>
    );
  }

  if (!authState.user) {
    return (
      <AuthPage
        onAuthenticated={(res) => {
          setAuthState({ loading: false, user: res.user, session: res.session });
        }}
      />
    );
  }

  const activeTitle =
    NAV_GROUPS.flatMap((g) => g.items).find((i) => i.id === activePage)?.label || 'Overview';

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div>
          <div className="brand-block">
            <div className="brand-title">
              <span className="brand-mark">CW</span>
              <span>CyberWatch</span>
            </div>
            <div className="brand-sub">Cybersecurity Operations</div>
          </div>

          <nav className="nav-scroll" aria-label="Workbench navigation">
            {NAV_GROUPS.map((group) => (
              <div key={group.label} className="nav-group">
                <div className="nav-group-label">{group.label}</div>
                {group.items.map((item) => {
                  const Icon = item.icon;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      className={`nav-item ${activePage === item.id ? 'active' : ''}`}
                      onClick={() => setActivePage(item.id)}
                    >
                      <Icon size={15} strokeWidth={1.8} />
                      <span>{item.label}</span>
                    </button>
                  );
                })}
              </div>
            ))}
          </nav>
        </div>

        <div className="sidebar-footer">
          <div style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{authState.user.name}</div>
          <div className="mono" style={{ fontSize: 11, wordBreak: 'break-all', marginTop: 2 }}>
            {authState.user.email}
          </div>
          <div style={{ fontSize: 11, marginTop: 6 }}>
            Always signed in until Log Out
          </div>
          <button
            type="button"
            className="btn btn-sm"
            style={{ width: '100%', justifyContent: 'center', marginTop: 10 }}
            onClick={handleLogout}
          >
            <LogOut size={13} />
            <span>Log Out</span>
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-title">
            <span>{activeTitle}</span>
          </div>
          <div className="topbar-meta">
            <span className="status-label">
              <span
                className="status-dot"
                style={{ background: serverOnline ? '#16a34a' : '#dc2626' }}
              />
              {serverOnline ? 'Connected' : 'Offline'}
            </span>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setTheme(theme === 'light' ? 'dark' : 'light')}
              title="Toggle daylight / dark console theme"
            >
              {theme === 'light' ? <Moon size={13} /> : <Sun size={13} />}
              <span>{theme === 'light' ? 'Dark Console' : 'Daylight'}</span>
            </button>
            <button type="button" className="btn btn-sm" onClick={handleLogout}>
              <LogOut size={13} />
              <span>Log Out</span>
            </button>
          </div>
        </header>

        <main className="page-body">
          {activePage === 'overview' && (
            <OverviewPage user={authState.user} onNavigate={setActivePage} />
          )}
          {activePage === 'software' && (
            <SoftwarePage
              onNavigate={setActivePage}
              onSelectProjectForLogs={(pid) => setSelectedLogProjectId(pid)}
              onSelectTargetForAudit={(url) => setSelectedAuditTarget(url)}
            />
          )}
          {activePage === 'logs' && (
            <LogAnalyzerPage
              initialProjectId={selectedLogProjectId}
              onNavigate={setActivePage}
            />
          )}
          {activePage === 'audit' && (
            <TargetAuditPage
              initialTarget={selectedAuditTarget}
              onNavigate={setActivePage}
            />
          )}
          {activePage === 'vulns' && <VulnerabilitiesPage />}
          {activePage === 'phishing' && <PhishingPage />}
          {activePage === 'scope' && <ScopeAuditPage />}
          {activePage === 'docs' && <DocsPage />}
        </main>
      </div>
    </div>
  );
}
