import React, { useEffect, useState } from 'react';
import { apiRequest } from '../utils/api.js';
import { SeverityBadge } from '../components/SeverityBadge.jsx';

export function OverviewPage({ user, onNavigate }) {
  const [overview, setOverview] = useState(null);
  const [health, setHealth] = useState(null);
  const [probeInput, setProbeInput] = useState('');
  const [probeResult, setProbeResult] = useState(null);
  const [error, setError] = useState('');

  const loadData = async () => {
    try {
      const [ov, hl] = await Promise.all([apiRequest('/api/overview'), apiRequest('/api/health')]);
      setOverview(ov);
      setHealth(hl);
    } catch (err) {
      setError(err.message);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const runDefenseProbe = async (e) => {
    e.preventDefault();
    if (!probeInput.trim()) return;
    setProbeResult(null);
    try {
      const res = await apiRequest('/api/defense/probe', {
        method: 'POST',
        body: JSON.stringify({ payload: probeInput }),
      });
      setProbeResult(res);
      loadData();
    } catch (err) {
      setProbeResult({
        blocked: true,
        matchedRules: err.data?.matchedRules || ['Input Filter'],
        message: err.message,
      });
      loadData();
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Workspace Overview</h1>
          <p>
            Signed in as <strong>{user.name}</strong> ({user.email})
            {user.organization ? ` • ${user.organization}` : ''}. All data in this workspace is isolated to your account.
          </p>
        </div>
        <div className="toolbar">
          <button className="btn" onClick={loadData}>
            Refresh Telemetry
          </button>
          <button className="btn btn-primary" onClick={() => onNavigate('software')}>
            Connect Software
          </button>
        </div>
      </div>

      {error && <div className="notice notice-error" style={{ marginBottom: 16 }}>{error}</div>}

      {overview && overview.projectsCount === 0 && (
        <div className="notice notice-warn" style={{ marginBottom: 16 }}>
          <div>
            <strong>Get started with your own software:</strong> Register an application in{' '}
            <button type="button" className="btn btn-sm" onClick={() => onNavigate('software')}>
              My Software &amp; API Keys
            </button>{' '}
            to stream live logs, or open{' '}
            <button type="button" className="btn btn-sm" onClick={() => onNavigate('logs')}>
              Log Analyzer
            </button>{' '}
            to upload your server logs directly.
          </div>
        </div>
      )}

      <div className="grid-4">
        <div className="stat-card">
          <div className="stat-label">My Software</div>
          <div className="stat-value">{overview?.projectsCount ?? '-'}</div>
          <div className="stat-note">{overview?.ingestedLogCount ?? 0} live log lines buffered</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Authorized Targets</div>
          <div className="stat-value">{overview?.authorizedScopeCount ?? '-'}</div>
          <div className="stat-note">Allowlisted &amp; attested hosts</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Open Findings</div>
          <div className="stat-value">{overview?.openVulnerabilities ?? '-'}</div>
          <div className="stat-note">{overview?.highRiskOpen ?? 0} High / Critical open</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Session &amp; Controls</div>
          <div className="stat-value" style={{ fontSize: 17, paddingTop: 5 }}>
            {health?.status === 'operational' ? 'Persistent Auth' : 'Checking...'}
          </div>
          <div className="stat-note">
            {health?.controls?.sessionPersistence || 'Always active until Log Out'}
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Security Operations Modules</h2>
              <div className="card-subtitle">Tools available for your own software and authorized infrastructure</div>
            </div>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Module</th>
                  <th>Purpose</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td><strong>My Software &amp; API Keys</strong></td>
                  <td>Register your apps, issue log ingestion API keys, and connect live log streams.</td>
                  <td><button className="btn btn-sm" onClick={() => onNavigate('software')}>Open</button></td>
                </tr>
                <tr>
                  <td><strong>Log Analyzer</strong></td>
                  <td>Inspect live ingested logs, uploaded .log/.json files, or pasted logs for attacks &amp; brute-force bursts.</td>
                  <td><button className="btn btn-sm" onClick={() => onNavigate('logs')}>Open</button></td>
                </tr>
                <tr>
                  <td><strong>Target &amp; Header Audit</strong></td>
                  <td>Audit HTTP security headers, TLS certs, DNS SPF/DMARC, and ports on your authorized apps.</td>
                  <td><button className="btn btn-sm" onClick={() => onNavigate('audit')}>Open</button></td>
                </tr>
                <tr>
                  <td><strong>Vulnerability &amp; CVSS</strong></td>
                  <td>Score findings with CVSS v3.1, scan your software&apos;s package.json, and track fixes.</td>
                  <td><button className="btn btn-sm" onClick={() => onNavigate('vulns')}>Open</button></td>
                </tr>
                <tr>
                  <td><strong>Phishing Analyzer</strong></td>
                  <td>Inspect suspicious .eml headers, SPF/DKIM/DMARC alignment, and URLs.</td>
                  <td><button className="btn btn-sm" onClick={() => onNavigate('phishing')}>Open</button></td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Input Sanitization &amp; Filter Check</h2>
              <div className="card-subtitle">
                Send a test input to verify the server&apos;s defensive filter and audit logging
              </div>
            </div>
          </div>
          <form onSubmit={runDefenseProbe}>
            <label className="field-label" htmlFor="defense-probe-input">Test Input String</label>
            <div style={{ display: 'flex', gap: 8, marginBottom: 10 }}>
              <input
                id="defense-probe-input"
                className="input mono"
                value={probeInput}
                onChange={(e) => setProbeInput(e.target.value)}
                placeholder="Enter payload or normal text to test server validation..."
              />
              <button type="submit" className="btn btn-primary" style={{ whiteSpace: 'nowrap' }}>
                Verify Filter
              </button>
            </div>
          </form>
          {probeResult && (
            <div className={`notice ${probeResult.blocked ? 'notice-error' : 'notice-pass'}`}>
              <div>
                <strong>{probeResult.blocked ? 'BLOCKED BY FILTER' : 'ALLOWED'}</strong> — {probeResult.message}
                {probeResult.matchedRules?.length > 0 && (
                  <div className="mono" style={{ marginTop: 4 }}>
                    Matched rules: {probeResult.matchedRules.join(', ')}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">Your Recent Activity &amp; Audit Trail</h2>
            <div className="card-subtitle">Events recorded exclusively for your signed-in account</div>
          </div>
          <button className="btn btn-sm" onClick={() => onNavigate('scope')}>
            View Full Trail
          </button>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Category</th>
                <th>Action</th>
                <th>Target</th>
                <th>Outcome</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody>
              {(overview?.recentEvents || []).map((evt) => (
                <tr key={evt.id}>
                  <td className="mono">{new Date(evt.timestamp).toLocaleString()}</td>
                  <td className="mono">{evt.category}</td>
                  <td className="mono">{evt.action}</td>
                  <td className="mono">{evt.target}</td>
                  <td><SeverityBadge level={evt.outcome} /></td>
                  <td>{evt.detail}</td>
                </tr>
              ))}
              {(!overview?.recentEvents || overview.recentEvents.length === 0) && (
                <tr>
                  <td colSpan={6} style={{ textAlign: 'center', color: 'var(--text-muted)' }}>
                    No events recorded yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
