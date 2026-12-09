import React, { useEffect, useState } from 'react';
import { apiRequest, downloadTextFile } from '../utils/api.js';
import { SeverityBadge } from '../components/SeverityBadge.jsx';

export function ScopeAuditPage() {
  const [targets, setTargets] = useState([]);
  const [events, setEvents] = useState([]);
  const [form, setForm] = useState({
    target: '',
    environment: '',
    owner: 'Intern Operator',
    notes: '',
    attested: false,
  });
  const [error, setError] = useState('');

  const loadScope = async () => {
    const res = await apiRequest('/api/scope');
    setTargets(res.targets || []);
    setEvents(res.events || []);
  };

  useEffect(() => {
    loadScope().catch((e) => setError(e.message));
  }, []);

  const addScope = async (e) => {
    e.preventDefault();
    setError('');
    try {
      await apiRequest('/api/scope', {
        method: 'POST',
        body: JSON.stringify(form),
      });
      setForm({ target: '', environment: '', owner: 'Intern Operator', notes: '', attested: false });
      loadScope();
    } catch (err) {
      setError(err.message);
    }
  };

  const removeScope = async (id) => {
    setError('');
    try {
      await apiRequest(`/api/scope/${id}`, { method: 'DELETE' });
      loadScope();
    } catch (err) {
      setError(err.message);
    }
  };

  const exportAuditJson = () => {
    downloadTextFile(
      `cyberwatch-audit-trail-${Date.now()}.json`,
      JSON.stringify({ exportedAt: new Date().toISOString(), targets, events }, null, 2),
      'application/json'
    );
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Authorized Scope &amp; Audit Trail</h1>
          <p>
            Manage explicitly owned/authorized test environments and inspect the tamper-evident operational event log.
          </p>
        </div>
        <button className="btn" onClick={exportAuditJson}>
          Export Audit Trail (.json)
        </button>
      </div>

      {error && <div className="notice notice-error" style={{ marginBottom: 14 }}>{error}</div>}

      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Register Authorized Environment</h2>
          </div>
          <form onSubmit={addScope} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div>
              <label className="field-label">Target URL or Hostname</label>
              <input
                className="input mono"
                required
                value={form.target}
                onChange={(e) => setForm({ ...form, target: e.target.value })}
                placeholder="e.g. http://192.168.1.50:8080 or https://staging.owned-lab.local"
              />
            </div>
            <div>
              <label className="field-label">Environment Name</label>
              <input
                className="input"
                required
                value={form.environment}
                onChange={(e) => setForm({ ...form, environment: e.target.value })}
                placeholder="e.g. Local Docker Juice Shop / Staging VM"
              />
            </div>
            <div>
              <label className="field-label">System Owner / Authorizer</label>
              <input
                className="input"
                required
                value={form.owner}
                onChange={(e) => setForm({ ...form, owner: e.target.value })}
              />
            </div>
            <div>
              <label className="field-label">Authorization Notes / Ticket Ref</label>
              <input
                className="input"
                value={form.notes}
                onChange={(e) => setForm({ ...form, notes: e.target.value })}
                placeholder="e.g. Owned local lab VM, approved for Capstone testing"
              />
            </div>
            <label style={{ display: 'flex', alignItems: 'flex-start', gap: 8, fontSize: 12.5 }}>
              <input
                type="checkbox"
                checked={form.attested}
                onChange={(e) => setForm({ ...form, attested: e.target.checked })}
              />
              <span>
                I attest that I own this system or hold explicit written authorization to inspect and test it.
              </span>
            </label>
            <button type="submit" className="btn btn-primary">
              Add to Authorized Scope
            </button>
          </form>
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Registered Scope Allowlist ({targets.length})</h2>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Target</th>
                  <th>Environment &amp; Owner</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {targets.map((t) => (
                  <tr key={t.id}>
                    <td className="mono">{t.target}</td>
                    <td>
                      <div><strong>{t.environment}</strong></div>
                      <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                        Owner: {t.owner}
                      </div>
                    </td>
                    <td>
                      {t.protected ? (
                        <span className="badge">Protected</span>
                      ) : (
                        <button className="btn btn-sm" onClick={() => removeScope(t.id)}>
                          Remove
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h2 className="card-title">Operational Audit Log ({events.length} entries)</h2>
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
              {events.map((evt) => (
                <tr key={evt.id}>
                  <td className="mono">{new Date(evt.timestamp).toLocaleString()}</td>
                  <td className="mono">{evt.category}</td>
                  <td className="mono">{evt.action}</td>
                  <td className="mono">{evt.target}</td>
                  <td><SeverityBadge level={evt.outcome} /></td>
                  <td>{evt.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

