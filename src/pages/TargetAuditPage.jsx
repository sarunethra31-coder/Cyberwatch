import React, { useEffect, useState } from 'react';
import { apiRequest } from '../utils/api.js';
import { SeverityBadge } from '../components/SeverityBadge.jsx';

export function TargetAuditPage({ initialTarget = '', onNavigate }) {
  const [target, setTarget] = useState(initialTarget || 'http://127.0.0.1:4100/api/health');
  const [checkPorts, setCheckPorts] = useState(true);
  const [authorizedTargets, setAuthorizedTargets] = useState([]);
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [scopeBlocked, setScopeBlocked] = useState(false);

  useEffect(() => {
    if (initialTarget) setTarget(initialTarget);
  }, [initialTarget]);

  useEffect(() => {
    apiRequest('/api/scope')
      .then((res) => setAuthorizedTargets(res.targets || []))
      .catch(() => {});
  }, []);

  const runInspection = async (e) => {
    e.preventDefault();
    setError('');
    setScopeBlocked(false);
    setLoading(true);
    try {
      const res = await apiRequest('/api/audit/inspect', {
        method: 'POST',
        body: JSON.stringify({ target, checkPorts }),
      });
      setReport(res);
    } catch (err) {
      setError(err.message);
      setScopeBlocked(Boolean(err.data?.scopeBlocked));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Target &amp; Header Audit</h1>
          <p>
            Inspect HTTP security headers, TLS certificates, DNS mail records, and local service ports on your authorized targets.
          </p>
        </div>
      </div>

      <div className="notice notice-warn" style={{ marginBottom: 16 }}>
        <div>
          <strong>Authorized Scope Policy Enforced:</strong> Active inspections only execute against{' '}
          <code>localhost</code>, <code>127.0.0.1</code>, RFC1918 lab ranges, or hosts explicitly attested in your{' '}
          <button
            type="button"
            className="btn btn-sm"
            style={{ marginLeft: 4 }}
            onClick={() => onNavigate('scope')}
          >
            Scope &amp; Audit Trail
          </button>
          . Unapproved external hosts and cloud metadata IPs are blocked with HTTP 403.
        </div>
      </div>

      <div className="card" style={{ marginBottom: 16 }}>
        <form onSubmit={runInspection}>
          <label className="field-label" htmlFor="audit-target-input">Target URL or Host</label>
          <div style={{ display: 'flex', gap: 10, marginBottom: 10 }}>
            <input
              id="audit-target-input"
              className="input mono"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="http://127.0.0.1:3000 or https://your-authorized-app.com"
            />
            <button type="submit" className="btn btn-primary" disabled={loading} style={{ whiteSpace: 'nowrap' }}>
              {loading ? 'Inspecting...' : 'Run Security Audit'}
            </button>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12.5 }}>
              <input
                type="checkbox"
                checked={checkPorts}
                onChange={(e) => setCheckPorts(e.target.checked)}
              />
              Include scoped service port reachability check (8 common service ports)
            </label>
            <div className="toolbar">
              {authorizedTargets.slice(0, 4).map((t) => (
                <button
                  key={t.id}
                  type="button"
                  className="btn btn-sm mono"
                  onClick={() => setTarget(t.target)}
                >
                  {t.host}
                </button>
              ))}
            </div>
          </div>
        </form>

        {error && (
          <div className="notice notice-error" style={{ marginTop: 12 }}>
            <div>
              <strong>{scopeBlocked ? 'SCOPE GUARD BLOCKED (403)' : 'Audit Error'}:</strong> {error}
            </div>
          </div>
        )}
      </div>

      {report && (
        <>
          <div className="grid-4">
            <div className="stat-card">
              <div className="stat-label">HTTP Posture Score</div>
              <div className="stat-value">{report.http.postureScore}/100</div>
              <div className="stat-note">
                {report.http.reachable ? `HTTP ${report.http.statusCode} in ${report.http.elapsedMs}ms` : 'Target unreachable'}
              </div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Scope Mode</div>
              <div className="stat-value mono" style={{ fontSize: 15, paddingTop: 6 }}>
                {report.scopeMode}
              </div>
              <div className="stat-note">Verified before socket/HTTP probe</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">TLS Certificate</div>
              <div className="stat-value" style={{ fontSize: 16, paddingTop: 6 }}>
                {report.tls.available ? `${report.tls.protocol}` : 'Plain HTTP / N/A'}
              </div>
              <div className="stat-note">
                {report.tls.available ? `${report.tls.daysRemaining} days until expiry` : report.tls.reason}
              </div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Open Service Ports</div>
              <div className="stat-value">
                {report.ports.filter((p) => p.state === 'OPEN').length}
              </div>
              <div className="stat-note">of {report.ports.length} checked ports</div>
            </div>
          </div>

          <div className="grid-2">
            <div className="card">
              <div className="card-header">
                <h2 className="card-title">HTTP Security Header Matrix</h2>
              </div>
              {report.http.reachable ? (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Header</th>
                        <th>Status</th>
                        <th>Observed / Remediation</th>
                      </tr>
                    </thead>
                    <tbody>
                      {report.http.headerChecks.map((h) => (
                        <tr key={h.key}>
                          <td><strong>{h.header}</strong></td>
                          <td><SeverityBadge level={h.status} /></td>
                          <td className="mono" style={{ wordBreak: 'break-word' }}>
                            {h.value || h.recommendation}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="notice notice-warn">{report.http.error}</div>
              )}

              {report.http.infoLeakHeaders?.length > 0 && (
                <div className="notice notice-warn" style={{ marginTop: 12 }}>
                  <div>
                    <strong>Information Disclosure Warnings:</strong> {report.http.infoLeakHeaders.join(' | ')}
                  </div>
                </div>
              )}
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
              {report.ports.length > 0 && (
                <div className="card">
                  <div className="card-header">
                    <h2 className="card-title">Scoped Service Port Check ({report.hostname})</h2>
                  </div>
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Port</th>
                          <th>Service</th>
                          <th>State</th>
                        </tr>
                      </thead>
                      <tbody>
                        {report.ports.map((p) => (
                          <tr key={p.port}>
                            <td className="mono">{p.port}</td>
                            <td>{p.service}</td>
                            <td>
                              <span className={`badge ${p.state === 'OPEN' ? 'badge-medium' : ''}`}>
                                {p.state}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              <div className="card">
                <div className="card-header">
                  <h2 className="card-title">DNS &amp; Email Authentication Records</h2>
                </div>
                {report.dns.skipped ? (
                  <p style={{ margin: 0, color: 'var(--text-secondary)' }}>{report.dns.reason}</p>
                ) : (
                  <div className="mono" style={{ fontSize: 12 }}>
                    <div><strong>A Records:</strong> {report.dns.aRecords.join(', ') || 'None'}</div>
                    <div style={{ marginTop: 6 }}>
                      <strong>SPF:</strong> {report.dns.spf || 'Missing TXT v=spf1'}
                    </div>
                    <div style={{ marginTop: 6 }}>
                      <strong>DMARC:</strong> {report.dns.dmarc || 'Missing _dmarc TXT record'}
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
