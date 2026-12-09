import React, { useEffect, useState } from 'react';
import { apiRequest } from '../utils/api.js';
import { SeverityBadge } from '../components/SeverityBadge.jsx';

export function PhishingPage() {
  const [subtab, setSubtab] = useState('analyzer');
  const [scenarios, setScenarios] = useState([]);
  const [rawEmail, setRawEmail] = useState('');
  const [report, setReport] = useState(null);
  const [answers, setAnswers] = useState({});
  const [error, setError] = useState('');

  useEffect(() => {
    apiRequest('/api/phishing/scenarios')
      .then((s) => setScenarios(s.trainingScenarios || []))
      .catch(() => {});
  }, []);

  const analyzeEmail = async () => {
    setError('');
    try {
      const res = await apiRequest('/api/phishing/analyze', {
        method: 'POST',
        body: JSON.stringify({ rawEmail }),
      });
      setReport(res);
    } catch (err) {
      setError(err.message);
    }
  };

  const handleEmlUpload = (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => setRawEmail(String(reader.result || ''));
    reader.readAsText(file);
  };

  const totalAnswered = Object.keys(answers).length;
  const correctCount = scenarios.filter((sc) => answers[sc.id] === (sc.isPhishing ? 'phishing' : 'safe')).length;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Phishing Analyzer &amp; Triage Lab</h1>
          <p>
            Inspect raw SMTP headers, SPF/DKIM/DMARC alignment, homograph URLs, or practice analyst triage.
          </p>
        </div>
      </div>

      <div className="subtabs">
        <button className={`subtab ${subtab === 'analyzer' ? 'active' : ''}`} onClick={() => setSubtab('analyzer')}>
          Header &amp; URL Inspector
        </button>
        <button className={`subtab ${subtab === 'simulator' ? 'active' : ''}`} onClick={() => setSubtab('simulator')}>
          Defensive Triage Simulator ({correctCount}/{scenarios.length})
        </button>
      </div>

      {subtab === 'analyzer' && (
        <>
          <div className="card" style={{ marginBottom: 16 }}>
            <div className="card-header">
              <div>
                <h2 className="card-title">Raw Email / .eml Artifact</h2>
                <div className="card-subtitle">Paste raw email headers + body or upload an .eml file to inspect</div>
              </div>
              <div className="toolbar">
                <label className="btn btn-sm" style={{ cursor: 'pointer' }}>
                  Upload .eml
                  <input type="file" accept=".eml,.txt" hidden onChange={handleEmlUpload} />
                </label>
                <button
                  className="btn btn-primary btn-sm"
                  disabled={!rawEmail.trim()}
                  onClick={analyzeEmail}
                >
                  Analyze Artifact
                </button>
              </div>
            </div>
            <textarea
              className="textarea"
              rows={9}
              value={rawEmail}
              onChange={(e) => setRawEmail(e.target.value)}
              placeholder="Paste raw email headers (From, Reply-To, Return-Path, Authentication-Results, Received) and message body..."
            />
            {error && <div className="notice notice-error" style={{ marginTop: 10 }}>{error}</div>}
          </div>

          {report && (
            <>
              <div className="grid-4">
                <div className="stat-card">
                  <div className="stat-label">Verdict</div>
                  <div style={{ marginTop: 8 }}>
                    <SeverityBadge level={report.verdict} />
                  </div>
                  <div className="stat-note">Weighted header + URL heuristic</div>
                </div>
                <div className="stat-card">
                  <div className="stat-label">Risk Score</div>
                  <div className="stat-value">{report.riskScore}/100</div>
                  <div className="stat-note">{report.indicators.length} indicators triggered</div>
                </div>
                <div className="stat-card">
                  <div className="stat-label">Auth Signals</div>
                  <div className="mono" style={{ marginTop: 8, fontSize: 12 }}>
                    SPF: {report.metadata.authStatus.spf} | DKIM: {report.metadata.authStatus.dkim}
                  </div>
                  <div className="mono" style={{ fontSize: 12 }}>
                    DMARC: {report.metadata.authStatus.dmarc}
                  </div>
                </div>
                <div className="stat-card">
                  <div className="stat-label">Extracted URLs</div>
                  <div className="stat-value">{report.urls.length}</div>
                  <div className="stat-note">{report.metadata.receivedHops} SMTP Received hops</div>
                </div>
              </div>

              <div className="grid-2">
                <div className="card">
                  <div className="card-header">
                    <h2 className="card-title">Detected Indicators</h2>
                  </div>
                  {report.indicators.length === 0 ? (
                    <div className="notice notice-pass">No phishing indicators detected in headers or links.</div>
                  ) : (
                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Severity</th>
                            <th>Category</th>
                            <th>Detail</th>
                          </tr>
                        </thead>
                        <tbody>
                          {report.indicators.map((ind, idx) => (
                            <tr key={idx}>
                              <td><SeverityBadge level={ind.severity} /></td>
                              <td><strong>{ind.category}</strong></td>
                              <td>{ind.detail}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                <div className="card">
                  <div className="card-header">
                    <h2 className="card-title">Header Alignment &amp; URLs</h2>
                  </div>
                  <div className="mono" style={{ fontSize: 12, marginBottom: 12 }}>
                    <div><strong>From:</strong> {report.metadata.from}</div>
                    <div><strong>Reply-To:</strong> {report.metadata.replyTo}</div>
                    <div><strong>Return-Path:</strong> {report.metadata.returnPath}</div>
                    <div><strong>Subject:</strong> {report.metadata.subject}</div>
                  </div>
                  {report.urls.length > 0 && (
                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>URL</th>
                            <th>Flags</th>
                          </tr>
                        </thead>
                        <tbody>
                          {report.urls.map((u) => (
                            <tr key={u.url}>
                              <td className="mono" style={{ wordBreak: 'break-all' }}>{u.url}</td>
                              <td>
                                {u.flags.length > 0 ? (
                                  <span style={{ color: 'var(--crit-text)' }}>{u.flags.join('; ')}</span>
                                ) : (
                                  <span style={{ color: 'var(--pass-text)' }}>No URL flags</span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </div>
            </>
          )}
        </>
      )}

      {subtab === 'simulator' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div className="notice">
            <div>
              <strong>Analyst Triage Exercise ({totalAnswered}/{scenarios.length} completed):</strong> Review each
              message&apos;s envelope headers, authentication status, and link destination before classifying it.
            </div>
          </div>

          {scenarios.map((sc) => {
            const chosen = answers[sc.id];
            const isCorrect = chosen && chosen === (sc.isPhishing ? 'phishing' : 'safe');
            return (
              <div key={sc.id} className="card">
                <div className="card-header">
                  <div>
                    <h2 className="card-title">{sc.title}</h2>
                    <div className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 2 }}>
                      {sc.auth}
                    </div>
                  </div>
                  <div className="toolbar">
                    <button
                      className={`btn btn-sm ${chosen === 'phishing' ? 'btn-primary' : ''}`}
                      onClick={() => setAnswers({ ...answers, [sc.id]: 'phishing' })}
                    >
                      Report Phishing
                    </button>
                    <button
                      className={`btn btn-sm ${chosen === 'safe' ? 'btn-primary' : ''}`}
                      onClick={() => setAnswers({ ...answers, [sc.id]: 'safe' })}
                    >
                      Mark Legitimate
                    </button>
                  </div>
                </div>
                <div className="mono" style={{ fontSize: 12, marginBottom: 8 }}>
                  <div><strong>From:</strong> {sc.from}</div>
                  <div><strong>Reply-To:</strong> {sc.replyTo}</div>
                  <div><strong>Subject:</strong> {sc.subject}</div>
                  <div><strong>Target Link:</strong> {sc.link}</div>
                </div>
                <p style={{ margin: '8px 0 0', color: 'var(--text-secondary)' }}>{sc.body}</p>

                {chosen && (
                  <div className={`notice ${isCorrect ? 'notice-pass' : 'notice-error'}`} style={{ marginTop: 12 }}>
                    <div>
                      <strong>{isCorrect ? 'Correct Assessment' : 'Missed Indicator'}</strong> — {sc.explanation}
                      <div className="mono" style={{ marginTop: 4 }}>
                        Key signals: {sc.correctIndicators.join(' • ')}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
