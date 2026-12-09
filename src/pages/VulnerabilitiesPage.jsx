import React, { useEffect, useState } from 'react';
import { apiRequest } from '../utils/api.js';
import { SeverityBadge } from '../components/SeverityBadge.jsx';

const INITIAL_METRICS = {
  AV: 'N',
  AC: 'L',
  PR: 'N',
  UI: 'N',
  S: 'U',
  C: 'H',
  I: 'L',
  A: 'N',
};

export function VulnerabilitiesPage() {
  const [subtab, setSubtab] = useState('tracker');
  const [vulns, setVulns] = useState([]);
  const [metrics, setMetrics] = useState(INITIAL_METRICS);
  const [cvssResult, setCvssResult] = useState(null);
  const [manifestText, setManifestText] = useState('');
  const [scanReport, setScanReport] = useState(null);
  const [form, setForm] = useState({ title: '', asset: '', cve: '', remediation: '' });
  const [error, setError] = useState('');

  const loadVulns = async () => {
    const res = await apiRequest('/api/vulnerabilities');
    setVulns(res.vulnerabilities || []);
  };

  useEffect(() => {
    loadVulns().catch((e) => setError(e.message));
  }, []);

  useEffect(() => {
    apiRequest('/api/cvss/calculate', {
      method: 'POST',
      body: JSON.stringify({ metrics }),
    })
      .then(setCvssResult)
      .catch(() => {});
  }, [metrics]);

  const addFinding = async (e) => {
    e.preventDefault();
    setError('');
    try {
      await apiRequest('/api/vulnerabilities', {
        method: 'POST',
        body: JSON.stringify({ ...form, metrics }),
      });
      setForm({ title: '', asset: '', cve: '', remediation: '' });
      await loadVulns();
      setSubtab('tracker');
    } catch (err) {
      setError(err.message);
    }
  };

  const updateStatus = async (id, status) => {
    await apiRequest(`/api/vulnerabilities/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    });
    loadVulns();
  };

  const runManifestScan = async () => {
    setError('');
    try {
      const res = await apiRequest('/api/vulnerabilities/scan-manifest', {
        method: 'POST',
        body: JSON.stringify({ manifest: manifestText }),
      });
      setScanReport(res);
    } catch (err) {
      setError(err.message);
    }
  };

  const handleManifestFile = (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => setManifestText(String(reader.result || ''));
    reader.readAsText(file);
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Vulnerability &amp; CVSS Workbench</h1>
          <p>
            Track assessment findings for your software, compute deterministic CVSS v3.1 scores, and audit package.json manifests.
          </p>
        </div>
      </div>

      <div className="subtabs">
        <button className={`subtab ${subtab === 'tracker' ? 'active' : ''}`} onClick={() => setSubtab('tracker')}>
          Findings Register ({vulns.length})
        </button>
        <button className={`subtab ${subtab === 'cvss' ? 'active' : ''}`} onClick={() => setSubtab('cvss')}>
          CVSS v3.1 Calculator &amp; Log Finding
        </button>
        <button className={`subtab ${subtab === 'deps' ? 'active' : ''}`} onClick={() => setSubtab('deps')}>
          Dependency CVE Scanner
        </button>
      </div>

      {error && <div className="notice notice-error" style={{ marginBottom: 14 }}>{error}</div>}

      {subtab === 'tracker' && (
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Your Tracked Findings</h2>
            <button className="btn btn-sm btn-primary" onClick={() => setSubtab('cvss')}>
              + New Finding
            </button>
          </div>
          {vulns.length === 0 ? (
            <div className="notice">
              No findings logged in your account yet. Use &ldquo;+ New Finding&rdquo; or run a Dependency CVE Scan.
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Severity</th>
                    <th>CVSS</th>
                    <th>Title &amp; Remediation</th>
                    <th>Asset</th>
                    <th>CWE / CVE</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {vulns.map((v) => (
                    <tr key={v.id}>
                      <td className="mono">{v.id}</td>
                      <td><SeverityBadge level={v.severity} /></td>
                      <td className="mono"><strong>{v.score.toFixed(1)}</strong></td>
                      <td style={{ maxWidth: 360 }}>
                        <div><strong>{v.title}</strong></div>
                        {v.remediation && (
                          <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 3 }}>
                            Fix: {v.remediation}
                          </div>
                        )}
                      </td>
                      <td className="mono">{v.asset}</td>
                      <td className="mono">{v.cve}</td>
                      <td>
                        <select
                          className="select"
                          style={{ width: 120 }}
                          value={v.status}
                          onChange={(e) => updateStatus(v.id, e.target.value)}
                        >
                          <option value="Open">Open</option>
                          <option value="Triaged">Triaged</option>
                          <option value="Mitigated">Mitigated</option>
                          <option value="Verified">Verified</option>
                        </select>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {subtab === 'cvss' && (
        <div className="grid-2">
          <div className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">CVSS v3.1 Base Metrics</h2>
                <div className="card-subtitle">Implemented per FIRST.org v3.1 specification</div>
              </div>
              {cvssResult && (
                <div style={{ textAlign: 'right' }}>
                  <div className="mono" style={{ fontSize: 22, fontWeight: 700 }}>{cvssResult.score.toFixed(1)}</div>
                  <SeverityBadge level={cvssResult.severity} />
                </div>
              )}
            </div>

            <div className="grid-2">
              {[
                ['AV', 'Attack Vector', [['N', 'Network (N)'], ['A', 'Adjacent (A)'], ['L', 'Local (L)'], ['P', 'Physical (P)']]],
                ['AC', 'Attack Complexity', [['L', 'Low (L)'], ['H', 'High (H)']]],
                ['PR', 'Privileges Required', [['N', 'None (N)'], ['L', 'Low (L)'], ['H', 'High (H)']]],
                ['UI', 'User Interaction', [['N', 'None (N)'], ['R', 'Required (R)']]],
                ['S', 'Scope', [['U', 'Unchanged (U)'], ['C', 'Changed (C)']]],
                ['C', 'Confidentiality', [['N', 'None (N)'], ['L', 'Low (L)'], ['H', 'High (H)']]],
                ['I', 'Integrity', [['N', 'None (N)'], ['L', 'Low (L)'], ['H', 'High (H)']]],
                ['A', 'Availability', [['N', 'None (N)'], ['L', 'Low (L)'], ['H', 'High (H)']]],
              ].map(([key, label, opts]) => (
                <div key={key}>
                  <label className="field-label">{label}</label>
                  <select
                    className="select"
                    value={metrics[key]}
                    onChange={(e) => setMetrics({ ...metrics, [key]: e.target.value })}
                  >
                    {opts.map(([val, text]) => (
                      <option key={val} value={val}>{text}</option>
                    ))}
                  </select>
                </div>
              ))}
            </div>

            {cvssResult && (
              <div className="notice" style={{ marginTop: 12 }}>
                <span className="mono">{cvssResult.vector}</span>
              </div>
            )}
          </div>

          <div className="card">
            <div className="card-header">
              <h2 className="card-title">Log Finding to Register</h2>
            </div>
            <form onSubmit={addFinding} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div>
                <label className="field-label">Finding Title</label>
                <input
                  className="input"
                  required
                  value={form.title}
                  onChange={(e) => setForm({ ...form, title: e.target.value })}
                  placeholder="e.g. Missing Rate Limit on Password Reset"
                />
              </div>
              <div>
                <label className="field-label">Affected Asset / Service</label>
                <input
                  className="input mono"
                  required
                  value={form.asset}
                  onChange={(e) => setForm({ ...form, asset: e.target.value })}
                  placeholder="e.g. auth-api.yourdomain.com"
                />
              </div>
              <div>
                <label className="field-label">CVE / CWE Identifier</label>
                <input
                  className="input mono"
                  value={form.cve}
                  onChange={(e) => setForm({ ...form, cve: e.target.value })}
                  placeholder="e.g. CWE-307 or CVE-2024-..."
                />
              </div>
              <div>
                <label className="field-label">Remediation Guidance</label>
                <textarea
                  className="textarea"
                  rows={3}
                  value={form.remediation}
                  onChange={(e) => setForm({ ...form, remediation: e.target.value })}
                  placeholder="Concrete remediation steps..."
                />
              </div>
              <button type="submit" className="btn btn-primary">
                Save Finding ({cvssResult ? `${cvssResult.severity} ${cvssResult.score.toFixed(1)}` : 'CVSS'})
              </button>
            </form>
          </div>
        </div>
      )}

      {subtab === 'deps' && (
        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">package.json / Lockfile Advisory Scanner</h2>
              <div className="card-subtitle">Upload or paste your software&apos;s package.json to check for known CVEs</div>
            </div>
            <div className="toolbar">
              <label className="btn btn-sm" style={{ cursor: 'pointer' }}>
                Upload package.json
                <input type="file" accept=".json" hidden onChange={handleManifestFile} />
              </label>
              <button className="btn btn-primary btn-sm" disabled={!manifestText.trim()} onClick={runManifestScan}>
                Scan Dependencies
              </button>
            </div>
          </div>

          <textarea
            className="textarea"
            rows={9}
            value={manifestText}
            onChange={(e) => setManifestText(e.target.value)}
            placeholder="Paste your project's package.json or package-lock.json contents here, or click Upload package.json..."
          />

          {scanReport && (
            <div style={{ marginTop: 16 }}>
              <div className="grid-3">
                <div className="stat-card">
                  <div className="stat-label">Packages Scanned</div>
                  <div className="stat-value">{scanReport.totalPackagesScanned}</div>
                </div>
                <div className="stat-card">
                  <div className="stat-label">Vulnerable Matches</div>
                  <div className="stat-value">{scanReport.vulnerableCount}</div>
                </div>
                <div className="stat-card">
                  <div className="stat-label">Clean Packages</div>
                  <div className="stat-value">{scanReport.cleanCount}</div>
                </div>
              </div>

              {scanReport.findings.length === 0 ? (
                <div className="notice notice-pass">
                  No known CVE advisories matched the scanned dependencies.
                </div>
              ) : (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Package</th>
                        <th>Spec</th>
                        <th>CVE</th>
                        <th>Severity</th>
                        <th>Description</th>
                        <th>Upgrade Command</th>
                      </tr>
                    </thead>
                    <tbody>
                      {scanReport.findings.map((f) => (
                        <tr key={`${f.package}-${f.cve}`}>
                          <td className="mono"><strong>{f.package}</strong></td>
                          <td className="mono">{f.installedSpec}</td>
                          <td className="mono">{f.cve}</td>
                          <td><SeverityBadge level={f.severity} /></td>
                          <td>{f.title}</td>
                          <td className="mono">{f.remediation}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
