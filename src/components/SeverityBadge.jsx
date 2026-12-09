import React from 'react';

export function SeverityBadge({ level }) {
  const norm = String(level || '').toLowerCase();
  let cls = 'badge';
  if (norm === 'critical' || norm === 'blocked' || norm === 'fail' || norm === 'high-risk phishing' || norm === 'missing') {
    cls = 'badge badge-critical';
  } else if (norm === 'high' || norm === 'flagged' || norm === 'suspicious' || norm === 'softfail' || norm === 'open') {
    cls = 'badge badge-high';
  } else if (norm === 'medium' || norm === 'triaged') {
    cls = 'badge badge-medium';
  } else if (
    norm === 'low' ||
    norm === 'pass' ||
    norm === 'allowed' ||
    norm === 'verified' ||
    norm === 'mitigated' ||
    norm === 'likely legitimate' ||
    norm === 'clean'
  ) {
    cls = 'badge badge-pass';
  }
  return <span className={cls}>{level}</span>;
}

