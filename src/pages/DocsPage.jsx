import React, { useEffect, useState } from 'react';
import { apiRequest, downloadTextFile } from '../utils/api.js';

export function DocsPage() {
  const [activeDoc, setActiveDoc] = useState('architecture');
  const [docContent, setDocContent] = useState('');
  const [docTitle, setDocTitle] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    setError('');
    apiRequest(`/api/docs/${activeDoc}`)
      .then((res) => {
        setDocTitle(res.title);
        setDocContent(res.content);
      })
      .catch((err) => setError(err.message));
  }, [activeDoc]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Architecture, Testing Report &amp; Capstone Docs</h1>
          <p>
            Submission documentation bundled directly from the repository <code>docs/</code> directory.
          </p>
        </div>
        {docContent && (
          <button
            className="btn"
            onClick={() => downloadTextFile(docTitle || `${activeDoc}.md`, docContent, 'text/markdown')}
          >
            Download {docTitle || 'Markdown'}
          </button>
        )}
      </div>

      <div className="subtabs">
        <button
          className={`subtab ${activeDoc === 'architecture' ? 'active' : ''}`}
          onClick={() => setActiveDoc('architecture')}
        >
          Security Architecture
        </button>
        <button
          className={`subtab ${activeDoc === 'testing' ? 'active' : ''}`}
          onClick={() => setActiveDoc('testing')}
        >
          Testing &amp; Verification Report
        </button>
        <button
          className={`subtab ${activeDoc === 'demo' ? 'active' : ''}`}
          onClick={() => setActiveDoc('demo')}
        >
          Demo Walkthrough Script
        </button>
      </div>

      <div className="card">
        {error ? (
          <div className="notice notice-error">{error}</div>
        ) : (
          <pre className="doc-pre">{docContent || 'Loading documentation...'}</pre>
        )}
      </div>
    </div>
  );
}

