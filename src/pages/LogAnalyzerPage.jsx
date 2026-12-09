import React, { useEffect, useState } from 'react';
import { apiRequest, downloadTextFile } from '../utils/api.js';
import { SeverityBadge } from '../components/SeverityBadge.jsx';

export function LogAnalyzerPage({ initialProjectId = 'ALL', onNavigate }) {
  const [projects, setProjects] = useState([]);
  const [selectedProjectId, setSelectedProjectId] = useState(initialProjectId || 'ALL');
  const [label, setLabel] = useState('Live Activity & Software Logs');
  const [rawLog, setRawLog] = useState('');
  const [liveCount, setLiveCount] = useState(0);
  const [history, setHistory] = useState([]);
  const [result, setResult] = useState(null);
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [ipFilter, setIpFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');

  const loadMetadataAndAutoAnalyze = async (projId = selectedProjectId, autoPopulate = true) => {
    try {
      const [projRes, histRes, ingRes] = await Promise.all([
        apiRequest('/api/projects'),
        apiRequest('/api/logs/history'),
        apiRequest(`/api/ingest/logs?projectId=${encodeURIComponent(projId)}`),
      ]);
      const projList = projRes.projects || [];
      const logs = ingRes.logs || [];
      setProjects(projList);
      setHistory(histRes.analyses || []);
      setLiveCount(logs.length);

      if (autoPopulate && logs.length > 0) {
        const combined = logs.map((l) => l.raw).join('\n');
        const proj = projList.find((p) => p.id === projId);
        const autoLabel =
          projId === 'workbench-telemetry'
            ? 'Workbench Activity Log'
            : proj
              ? `${proj.name} Live Stream`
              : 'Live Activity & Software Logs';
        setLabel(autoLabel);
        setRawLog(combined);
        const analysis = await apiRequest('/api/logs/analyze', {
          method: 'POST',
          body: JSON.stringify({
            label: autoLabel,
            rawLog: combined,
            projectId: projId === 'ALL' ? null : projId,
            saveHistory: false,
          }),
        });
        setResult(analysis);
        setInfo(`Showing ${logs.length} live recorded log line(s).`);
      } else if (autoPopulate && logs.length === 0) {
        setRawLog('');
        setResult(null);
      }
    } catch (err) {
      setError(err.message);
    }
  };

  useEffect(() => {
    loadMetadataAndAutoAnalyze(selectedProjectId, true);
  }, [selectedProjectId]);

  const loadLiveBuffer = async () => {
    setError('');
    setInfo('');
    await loadMetadataAndAutoAnalyze(selectedProjectId, true);
  };

  const clearLiveBuffer = async () => {
    await apiRequest(`/api/ingest/logs?projectId=${encodeURIComponent(selectedProjectId)}`, {
      method: 'DELETE',
    });
    setLiveCount(0);
    setRawLog('');
    setResult(null);
    setInfo('Cleared live recorded log buffer.');
  };

  const runAnalysis = async () => {
    setError('');
    setInfo('');
    setLoading(true);
    try {
      const res = await apiRequest('/api/logs/analyze', {
        method: 'POST',
        body: JSON.stringify({
          label,
          rawLog,
          projectId: selectedProjectId === 'ALL' ? null : selectedProjectId,
          saveHistory: true,
        }),
      });
      setResult(res);
      setInfo('Threat analysis completed and saved to Analysis History.');
      await loadMetadataAndAutoAnalyze(selectedProjectId, false);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleFileUpload = (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setLabel(file.name);
    setInfo(`Loaded file "${file.name}". Click "Run & Save Analysis" to inspect.`);
    const reader = new FileReader();
    reader.onload = () => setRawLog(String(reader.result || ''));
    reader.readAsText(file);
  };

  const restoreHistoryItem = (item) => {
    setLabel(item.label);
    if (item.rawLog) setRawLog(item.rawLog);
    if (item.result) setResult(item.result);
    setInfo(`Restored saved analysis "${item.label}" from ${new Date(item.analyzedAt).toLocaleString()}.`);
  };

  const exportMarkdown = () => {
    if (!result) return;
    const lines = [
      `# Log Analysis Incident Report — ${label}`,
      `Generated: ${new Date().toISOString()}`,
      '',
      `## Summary`,
      `- Parsed events: ${result.summary.parsedEvents}`,
      `- Flagged threats: ${result.summary.flaggedEvents}`,
      `- Unique source IPs: ${result.summary.uniqueIps}`,
      `- Brute-force IPs (>=5 failures): ${result.summary.bruteForceIps}`,
      '',
      `## Top Source IPs`,
      ...result.topIps.map(
        (ip) => `- \`${ip.ip}\` — ${ip.requests} reqs, ${ip.authFailures} auth failures, risk ${ip.riskScore}/100`
      ),
      '',
      `## Flagged Events`,
      ...result.findings.map(
        (f) =>
          `- [Line ${f.lineNo}] **${f.severity}** \`${f.ip}\` ${f.method} \`${f.target}\` (${f.rules.map((r) => r.name).join(', ')})`
      ),
    ];
    downloadTextFile(`log-incident-report-${Date.now()}.md`, lines.join('\n'), 'text/markdown');
  };

  const filteredFindings = (result?.findings || []).filter((f) => {
    if (severityFilter !== 'ALL' && f.severity !== severityFilter) return false;
    if (ipFilter.trim() && !f.ip.includes(ipFilter.trim())) return false;
    return true;
  });

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Log Analyzer</h1>
          <p>
            Automatically records your HTTP/security actions and connected software logs in real time, or upload any external log file.
          </p>
        </div>
        <div className="toolbar">
          <button className="btn" onClick={() => onNavigate('software')}>
            Connect External Software
          </button>
          {result && (
            <button className="btn" onClick={exportMarkdown}>
              Export Incident Report (.md)
            </button>
          )}
        </div>
      </div>

      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-header">
          <div>
            <h2 className="card-title">Log Source</h2>
            <div className="card-subtitle">
              Live recorded buffer: <strong>{liveCount}</strong> log line(s) captured
            </div>
          </div>
          <div className="toolbar">
            <select
              className="select"
              style={{ width: 220 }}
              value={selectedProjectId}
              onChange={(e) => setSelectedProjectId(e.target.value)}
            >
              <option value="ALL">All Logs (Software + Workbench)</option>
              <option value="workbench-telemetry">Workbench Activity Log</option>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>{p.name}</option>
              ))}
            </select>
            <button className="btn btn-sm" onClick={loadLiveBuffer}>
              Refresh Live Logs ({liveCount})
            </button>
            {liveCount > 0 && (
              <button className="btn btn-sm" onClick={clearLiveBuffer}>
                Clear Buffer
              </button>
            )}
            <label className="btn btn-sm" style={{ cursor: 'pointer' }}>
              Upload .log / .json
              <input type="file" accept=".log,.txt,.json,.jsonl" hidden onChange={handleFileUpload} />
            </label>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '280px 1fr', gap: 12, marginBottom: 10 }}>
          <div>
            <label className="field-label" htmlFor="log-batch-label">Analysis Label</label>
            <input
              id="log-batch-label"
              className="input"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
            />
          </div>
          <div style={{ display: 'flex', alignItems: 'flex-end', justifyContent: 'flex-end', gap: 8 }}>
            {rawLog && (
              <button className="btn" onClick={() => setRawLog('')}>
                Clear Editor
              </button>
            )}
            <button className="btn btn-primary" onClick={runAnalysis} disabled={loading || !rawLog.trim()}>
              {loading ? 'Analyzing...' : 'Run & Save Analysis'}
            </button>
          </div>
        </div>

        <textarea
          className="textarea"
          rows={8}
          value={rawLog}
          onChange={(e) => setRawLog(e.target.value)}
          placeholder="Actions you perform in the workbench and logs sent from your software appear here automatically, or you can paste/upload any log file..."
        />
        {info && <div className="notice" style={{ marginTop: 10 }}>{info}</div>}
        {error && <div className="notice notice-error" style={{ marginTop: 10 }}>{error}</div>}
      </div>

      {result && (
        <>
          <div className="grid-4">
            <div className="stat-card">
              <div className="stat-label">Parsed Events</div>
              <div className="stat-value">{result.summary.parsedEvents}</div>
              <div className="stat-note">of {result.summary.totalLines} raw lines</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Flagged Threats</div>
              <div className="stat-value">{result.summary.flaggedEvents}</div>
              <div className="stat-note">
                {result.summary.severityCounts.Critical || 0} Critical, {result.summary.severityCounts.High || 0} High
              </div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Unique IPs</div>
              <div className="stat-value">{result.summary.uniqueIps}</div>
              <div className="stat-note">4xx: {result.summary.statusBuckets['4xx']} | 2xx: {result.summary.statusBuckets['2xx']}</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Brute-Force Alerts</div>
              <div className="stat-value">{result.summary.bruteForceIps}</div>
              <div className="stat-note">IPs with &ge;5 auth failures</div>
            </div>
          </div>

          {result.bruteForceAlerts.length > 0 && (
            <div className="notice notice-error" style={{ marginBottom: 16, flexDirection: 'column', gap: 6 }}>
              <strong>Brute-Force Correlation Alert</strong>
              {result.bruteForceAlerts.map((b) => (
                <div key={b.ip} className="mono">
                  {b.ip}: {b.authFailures} authentication failures ({b.totalRequests} total requests) — {b.recommendation}
                </div>
              ))}
            </div>
          )}

          <div className="grid-2">
            <div className="card">
              <div className="card-header">
                <h2 className="card-title">Hourly Traffic vs. Flagged Activity</h2>
              </div>
              {result.timeline.map((bucket) => {
                const maxTotal = Math.max(...result.timeline.map((t) => t.total), 1);
                const cleanCount = Math.max(0, bucket.total - bucket.flagged);
                const cleanPct = (cleanCount / maxTotal) * 100;
                const flagPct = (bucket.flagged / maxTotal) * 100;
                return (
                  <div key={bucket.bucket} className="bar-row">
                    <span className="mono">{bucket.bucket}</span>
                    <div className="bar-track">
                      <div className="bar-fill-ok" style={{ width: `${cleanPct}%` }} />
                      <div className="bar-fill-flag" style={{ width: `${flagPct}%` }} />
                    </div>
                    <span className="mono" style={{ textAlign: 'right' }}>
                      {bucket.flagged}/{bucket.total}
                    </span>
                  </div>
                );
              })}
            </div>

            <div className="card">
              <div className="card-header">
                <h2 className="card-title">Top Source IPs by Risk Score</h2>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Source IP</th>
                      <th>Reqs</th>
                      <th>Auth Fail</th>
                      <th>Risk</th>
                      <th>Indicators</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.topIps.map((ip) => (
                      <tr key={ip.ip}>
                        <td className="mono">{ip.ip}</td>
                        <td className="mono">{ip.requests}</td>
                        <td className="mono">{ip.authFailures}</td>
                        <td className="mono"><strong>{ip.riskScore}</strong>/100</td>
                        <td>{ip.rules.join('; ') || 'Clean traffic'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          <div className="card" style={{ marginBottom: 16 }}>
            <div className="card-header">
              <div>
                <h2 className="card-title">Matched Threat Events ({filteredFindings.length})</h2>
                <div className="card-subtitle">Mapped to MITRE ATT&amp;CK technique IDs</div>
              </div>
              <div className="toolbar">
                <input
                  className="input"
                  style={{ width: 160 }}
                  placeholder="Filter by IP..."
                  value={ipFilter}
                  onChange={(e) => setIpFilter(e.target.value)}
                />
                <select
                  className="select"
                  style={{ width: 140 }}
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                >
                  <option value="ALL">All Severities</option>
                  <option value="Critical">Critical</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                </select>
              </div>
            </div>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Line</th>
                    <th>Severity</th>
                    <th>Source IP</th>
                    <th>Method / Proc</th>
                    <th>Target / Payload</th>
                    <th>Detection Rule (MITRE)</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredFindings.map((f) => (
                    <tr key={`${f.lineNo}-${f.ip}`}>
                      <td className="mono">{f.lineNo}</td>
                      <td><SeverityBadge level={f.severity} /></td>
                      <td className="mono">{f.ip}</td>
                      <td className="mono">{f.method} {f.status ? `(${f.status})` : ''}</td>
                      <td className="mono" style={{ maxWidth: 340, wordBreak: 'break-all' }}>{f.target}</td>
                      <td>
                        {f.rules.map((r) => (
                          <div key={r.id}>
                            {r.name} <span className="mono" style={{ color: 'var(--text-muted)' }}>({r.mitre})</span>
                          </div>
                        ))}
                      </td>
                    </tr>
                  ))}
                  {filteredFindings.length === 0 && (
                    <tr>
                      <td colSpan={6} style={{ textAlign: 'center', color: 'var(--text-muted)' }}>
                        No suspicious patterns flagged in these log lines.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {history.length > 0 && (
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Saved Analysis History ({history.length})</h2>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Analyzed At</th>
                  <th>Label</th>
                  <th>Source</th>
                  <th>Events</th>
                  <th>Flagged</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {history.slice(0, 12).map((h) => (
                  <tr key={h.id}>
                    <td className="mono">{new Date(h.analyzedAt).toLocaleString()}</td>
                    <td><strong>{h.label}</strong></td>
                    <td className="mono">{h.projectName || 'Manual'}</td>
                    <td className="mono">{h.summary.parsedEvents}</td>
                    <td className="mono">{h.summary.flaggedEvents}</td>
                    <td>
                      <button className="btn btn-sm" onClick={() => restoreHistoryItem(h)}>
                        Open
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
