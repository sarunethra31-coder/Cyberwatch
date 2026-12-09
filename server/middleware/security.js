import { recordAuditEvent } from '../store.js';

const RATE_BUCKETS = new Map();
const WINDOW_MS = 60_000;
const MAX_REQUESTS_PER_WINDOW = 120;

export function securityHeadersMiddleware(req, res, next) {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'geolocation=(), camera=(), microphone=()');
  res.setHeader('Cache-Control', 'no-store');
  next();
}

export function createRateLimiter({ maxRequests = MAX_REQUESTS_PER_WINDOW, windowMs = WINDOW_MS } = {}) {
  return (req, res, next) => {
    const key = req.ip || '127.0.0.1';
    const now = Date.now();
    const entry = RATE_BUCKETS.get(key) || { timestamps: [] };
    entry.timestamps = entry.timestamps.filter((t) => now - t < windowMs);

    if (entry.timestamps.length >= maxRequests) {
      RATE_BUCKETS.set(key, entry);
      recordAuditEvent({
        category: 'DEFENSE',
        action: 'RATE_LIMIT_TRIGGERED',
        target: req.originalUrl,
        outcome: 'BLOCKED',
        detail: `Client ${key} exceeded ${maxRequests} req/${windowMs / 1000}s window.`,
      });
      res.status(429).json({
        error: 'Rate limit exceeded. Request blocked by CyberWatch defense middleware.',
      });
      return;
    }

    entry.timestamps.push(now);
    RATE_BUCKETS.set(key, entry);
    res.setHeader('X-RateLimit-Limit', String(maxRequests));
    res.setHeader('X-RateLimit-Remaining', String(Math.max(0, maxRequests - entry.timestamps.length)));
    next();
  };
}

const PROBE_SIGNATURES = [
  { name: 'SQL Injection', regex: /(\bunion\b.*\bselect\b|'\s*or\s*1\s*=\s*1|sleep\s*\()/i },
  { name: 'Cross-Site Scripting', regex: /(<script\b|onerror\s*=|javascript:)/i },
  { name: 'Path Traversal', regex: /(\.\.\/|\.\.\\|%2e%2e|\/etc\/passwd)/i },
  { name: 'Command Injection', regex: /(;\s*(cat|whoami|id|bash)\b|\$\([^)]+\))/i },
];

export function evaluateDefensiveProbe(payload) {
  const raw = String(payload || '');
  const matched = [];
  for (const sig of PROBE_SIGNATURES) {
    if (sig.regex.test(raw)) {
      matched.push(sig.name);
    }
  }
  const blocked = matched.length > 0;
  return {
    blocked,
    matchedRules: matched,
    sanitizedOutput: raw.replace(/[<>"'`;]/g, ''),
  };
}

