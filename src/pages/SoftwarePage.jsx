import React, { useEffect, useState } from 'react';
import { apiRequest } from '../utils/api.js';

export function SoftwarePage({ onNavigate, onSelectProjectForLogs, onSelectTargetForAudit }) {
  const [projects, setProjects] = useState([]);
  const [selectedProjectId, setSelectedProjectId] = useState(null);
  const [form, setForm] = useState({
    name: '',
    stack: 'Node.js / Express',
    baseUrl: '',
    environment: 'Production',
    addToScope: true,
    attested: false,
  });
  const [copiedId, setCopiedId] = useState('');
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');

  const loadProjects = async () => {
    const res = await apiRequest('/api/projects');
    const list = res.projects || [];
    setProjects(list);
    if (!selectedProjectId && list.length > 0) {
      setSelectedProjectId(list[0].id);
    }
  };

  useEffect(() => {
    loadProjects().catch((e) => setError(e.message));
  }, []);

  const createProject = async (e) => {
    e.preventDefault();
    setError('');
    setInfo('');
    try {
      const res = await apiRequest('/api/projects', {
        method: 'POST',
        body: JSON.stringify(form),
      });
      setForm({
        name: '',
        stack: 'Node.js / Express',
        baseUrl: '',
        environment: 'Production',
        addToScope: true,
        attested: false,
      });
      setSelectedProjectId(res.project.id);
      setInfo(`Registered "${res.project.name}" and generated an ingestion API key.`);
      await loadProjects();
    } catch (err) {
      setError(err.message);
    }
  };

  const rotateKey = async (id) => {
    setError('');
    const res = await apiRequest(`/api/projects/${id}/rotate-key`, { method: 'POST' });
    setInfo(`Rotated API key for "${res.project.name}".`);
    loadProjects();
  };

  const deleteProject = async (id) => {
    setError('');
    await apiRequest(`/api/projects/${id}`, { method: 'DELETE' });
    if (selectedProjectId === id) setSelectedProjectId(null);
    loadProjects();
  };

  const copyText = async (id, text) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId(''), 1800);
    } catch {
      // clipboard fallback ignored
    }
  };

  const selectedProject = projects.find((p) => p.id === selectedProjectId) || projects[0] || null;
  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://127.0.0.1:4100';

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>My Software &amp; API Keys</h1>
          <p>
            Register your own software applications to generate log-ingestion API keys and connect them to security audits.
          </p>
        </div>
      </div>

      {error && <div className="notice notice-error" style={{ marginBottom: 14 }}>{error}</div>}
      {info && <div className="notice notice-pass" style={{ marginBottom: 14 }}>{info}</div>}

      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Register New Software Application</h2>
          </div>
          <form onSubmit={createProject} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div>
              <label className="field-label">Software / Service Name</label>
              <input
                className="input"
                required
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                placeholder="e.g. Storefront API, Billing Service, Campus Portal"
              />
            </div>

            <div className="grid-2" style={{ marginBottom: 0 }}>
              <div>
                <label className="field-label">Tech Stack</label>
                <input
                  className="input"
                  value={form.stack}
                  onChange={(e) => setForm({ ...form, stack: e.target.value })}
                  placeholder="Node.js, Python, Go, Nginx"
                />
              </div>
              <div>
                <label className="field-label">Environment</label>
                <select
                  className="select"
                  value={form.environment}
                  onChange={(e) => setForm({ ...form, environment: e.target.value })}
                >
                  <option value="Production">Production</option>
                  <option value="Staging">Staging</option>
                  <option value="Local Development">Local Development</option>
                </select>
              </div>
            </div>

            <div>
              <label className="field-label">Base URL (Optional, for Header/TLS Audits)</label>
              <input
                className="input mono"
                value={form.baseUrl}
                onChange={(e) => setForm({ ...form, baseUrl: e.target.value })}
                placeholder="e.g. http://127.0.0.1:3000 or https://app.yourdomain.com"
              />
            </div>

            {form.baseUrl.trim() && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12.5 }}>
                  <input
                    type="checkbox"
                    checked={form.addToScope}
                    onChange={(e) => setForm({ ...form, addToScope: e.target.checked })}
                  />
                  <span>Add this Base URL to my Authorized Scope list</span>
                </label>
                {form.addToScope && (
                  <label style={{ display: 'flex', alignItems: 'flex-start', gap: 8, fontSize: 12.5 }}>
                    <input
                      type="checkbox"
                      checked={form.attested}
                      onChange={(e) => setForm({ ...form, attested: e.target.checked })}
                    />
                    <span>I own this software or hold explicit permission to test this URL.</span>
                  </label>
                )}
              </div>
            )}

            <button type="submit" className="btn btn-primary">
              Register Software &amp; Generate API Key
            </button>
          </form>
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Registered Software ({projects.length})</h2>
          </div>
          {projects.length === 0 ? (
            <div className="notice">
              No software registered yet. Add your application on the left to get an ingestion API key.
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Application</th>
                    <th>Ingested Lines</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {projects.map((p) => (
                    <tr
                      key={p.id}
                      style={{
                        background: selectedProject?.id === p.id ? 'var(--accent-soft)' : undefined,
                      }}
                    >
                      <td>
                        <div><strong>{p.name}</strong></div>
                        <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                          {p.stack} • {p.environment}
                        </div>
                        {p.baseUrl && (
                          <div className="mono" style={{ fontSize: 11.5 }}>{p.baseUrl}</div>
                        )}
                      </td>
                      <td className="mono">{p.ingestedCount || 0}</td>
                      <td>
                        <div className="toolbar">
                          <button
                            className="btn btn-sm"
                            onClick={() => setSelectedProjectId(p.id)}
                          >
                            Keys &amp; Setup
                          </button>
                          <button
                            className="btn btn-sm"
                            onClick={() => {
                              onSelectProjectForLogs(p.id);
                              onNavigate('logs');
                            }}
                          >
                            Logs
                          </button>
                          {p.baseUrl && (
                            <button
                              className="btn btn-sm"
                              onClick={() => {
                                onSelectTargetForAudit(p.baseUrl);
                                onNavigate('audit');
                              }}
                            >
                              Audit
                            </button>
                          )}
                          <button className="btn btn-sm" onClick={() => deleteProject(p.id)}>
                            Remove
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {selectedProject && (
        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Live Log Ingestion Setup — {selectedProject.name}</h2>
              <div className="card-subtitle">
                Send real logs from your software to <code>{origin}/api/ingest/logs</code> using this API key
              </div>
            </div>
            <div className="toolbar">
              <button
                className="btn btn-sm"
                onClick={() => copyText('apikey', selectedProject.apiKey)}
              >
                {copiedId === 'apikey' ? 'Copied Key' : 'Copy API Key'}
              </button>
              <button className="btn btn-sm" onClick={() => rotateKey(selectedProject.id)}>
                Rotate Key
              </button>
            </div>
          </div>

          <div className="notice" style={{ marginBottom: 14 }}>
            <span className="mono"><strong>x-api-key:</strong> {selectedProject.apiKey}</span>
          </div>

          <div className="grid-2" style={{ marginBottom: 0 }}>
            <div>
              <div className="field-label">cURL / Shell Log Forwarder</div>
              <pre className="doc-pre">{`curl -X POST ${origin}/api/ingest/logs \\
  -H "Content-Type: application/json" \\
  -H "x-api-key: ${selectedProject.apiKey}" \\
  -d '{"source":"${selectedProject.name}","lines":["203.0.113.10 - - [09/Dec/2026:12:00:00 +0000] \\"GET /login HTTP/1.1\\" 200 512 \\"-\\" \\"Mozilla/5.0\\""]}'`}</pre>
            </div>
            <div>
              <div className="field-label">Node.js / Express Middleware Forwarder</div>
              <pre className="doc-pre">{`await fetch("${origin}/api/ingest/logs", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "x-api-key": "${selectedProject.apiKey}"
  },
  body: JSON.stringify({
    source: "${selectedProject.name}",
    lines: [logLine]
  })
});`}</pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

