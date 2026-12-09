import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';

const HEADER_POLICY = [
  {
    key: 'content-security-policy',
    label: 'Content-Security-Policy (CSP)',
    weight: 20,
    severity: 'High',
    recommendation: "Set Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'.",
  },
  {
    key: 'strict-transport-security',
    label: 'Strict-Transport-Security (HSTS)',
    weight: 15,
    severity: 'Medium',
    recommendation: 'Enable HSTS on HTTPS origins: max-age=31536000; includeSubDomains.',
  },
  {
    key: 'x-frame-options',
    label: 'X-Frame-Options',
    weight: 12,
    severity: 'Medium',
    recommendation: 'Add X-Frame-Options: DENY (or SAMEORIGIN) to prevent clickjacking.',
  },
  {
    key: 'x-content-type-options',
    label: 'X-Content-Type-Options',
    weight: 12,
    severity: 'Low',
    recommendation: 'Set X-Content-Type-Options: nosniff to prevent MIME-sniffing.',
  },
  {
    key: 'referrer-policy',
    label: 'Referrer-Policy',
    weight: 10,
    severity: 'Low',
    recommendation: 'Set Referrer-Policy: strict-origin-when-cross-origin.',
  },
  {
    key: 'permissions-policy',
    label: 'Permissions-Policy',
    weight: 10,
    severity: 'Low',
    recommendation: 'Restrict powerful browser APIs (e.g., geolocation=(), camera=(), microphone=()).',
  },
];

const SAFE_AUDIT_PORTS = [
  { port: 80, service: 'HTTP' },
  { port: 443, service: 'HTTPS' },
  { port: 3000, service: 'App Dev' },
  { port: 4100, service: 'CyberWatch' },
  { port: 5173, service: 'Vite Dev' },
  { port: 5432, service: 'PostgreSQL' },
  { port: 6379, service: 'Redis' },
  { port: 8080, service: 'HTTP Alt' },
];

function probePort(host, port, timeoutMs = 450) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    const finish = (open) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(open);
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
    socket.connect(port, host);
  });
}

function inspectTlsCertificate(host, port = 443) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host, port, servername: host, rejectUnauthorized: false, timeout: 3000 },
      () => {
        const cert = socket.getPeerCertificate();
        const protocol = socket.getProtocol();
        const cipher = socket.getCipher();
        socket.end();
        if (!cert || !cert.subject) {
          resolve({ available: false, reason: 'No peer certificate returned.' });
          return;
        }
        const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
        const daysRemaining = validTo ? Math.floor((validTo.getTime() - Date.now()) / 86400000) : null;
        resolve({
          available: true,
          protocol,
          cipher: cipher?.name || 'unknown',
          subjectCN: cert.subject.CN || '-',
          issuerCN: cert.issuer?.CN || cert.issuer?.O || '-',
          validFrom: cert.valid_from,
          validTo: cert.valid_to,
          daysRemaining,
          authorized: socket.authorized,
        });
      }
    );
    socket.on('error', (err) => {
      resolve({ available: false, reason: err.message });
    });
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ available: false, reason: 'TLS handshake timed out.' });
    });
  });
}

async function inspectDnsAndMailAuth(hostname) {
  if (hostname === 'localhost' || net.isIP(hostname) !== 0) {
    return {
      skipped: true,
      reason: 'DNS/SPF/DMARC lookup is skipped for IP addresses and localhost.',
    };
  }
  const result = { skipped: false, aRecords: [], mxRecords: [], spf: null, dmarc: null };
  try {
    result.aRecords = await dns.resolve4(hostname);
  } catch {
    result.aRecords = [];
  }
  try {
    result.mxRecords = await dns.resolveMx(hostname);
  } catch {
    result.mxRecords = [];
  }
  try {
    const txt = await dns.resolveTxt(hostname);
    const flat = txt.map((parts) => parts.join(''));
    result.spf = flat.find((r) => r.toLowerCase().startsWith('v=spf1')) || null;
  } catch {
    result.spf = null;
  }
  try {
    const dmarcTxt = await dns.resolveTxt(`_dmarc.${hostname}`);
    const flat = dmarcTxt.map((parts) => parts.join(''));
    result.dmarc = flat.find((r) => r.toLowerCase().startsWith('v=dmarc1')) || null;
  } catch {
    result.dmarc = null;
  }
  return result;
}

export async function inspectAuthorizedTarget(parsedUrl, { checkPorts = true } = {}) {
  const hostname = parsedUrl.hostname;
  const port = parsedUrl.port ? Number(parsedUrl.port) : parsedUrl.protocol === 'https:' ? 443 : 80;

  let httpReport = null;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);

  try {
    const start = Date.now();
    const response = await fetch(parsedUrl.toString(), {
      method: 'GET',
      redirect: 'manual',
      signal: controller.signal,
    });
    const elapsedMs = Date.now() - start;
    clearTimeout(timer);

    const headersObj = {};
    response.headers.forEach((value, key) => {
      headersObj[key.toLowerCase()] = value;
    });

    let score = 100;
    const headerChecks = [];

    for (const rule of HEADER_POLICY) {
      const presentVal = headersObj[rule.key];
      const passed = Boolean(presentVal);
      if (!passed) {
        if (rule.key === 'strict-transport-security' && parsedUrl.protocol !== 'https:') {
          // Only half penalty if inspecting local HTTP dev server, but note it clearly
          score -= Math.round(rule.weight / 2);
        } else {
          score -= rule.weight;
        }
      }
      headerChecks.push({
        header: rule.label,
        key: rule.key,
        status: passed ? 'PASS' : 'MISSING',
        value: presentVal || null,
        severity: passed ? 'Info' : rule.severity,
        recommendation: passed ? 'Configured' : rule.recommendation,
      });
    }

    // Check information disclosure headers
    const infoLeakHeaders = [];
    if (headersObj['x-powered-by']) {
      score -= 10;
      infoLeakHeaders.push(`X-Powered-By: ${headersObj['x-powered-by']}`);
    }
    if (headersObj['server'] && /\d/.test(headersObj['server'])) {
      score -= 5;
      infoLeakHeaders.push(`Server: ${headersObj['server']}`);
    }
    if (headersObj['access-control-allow-origin'] === '*') {
      score -= 6;
      infoLeakHeaders.push('Access-Control-Allow-Origin: * (wildcard CORS)');
    }

    httpReport = {
      reachable: true,
      statusCode: response.status,
      elapsedMs,
      postureScore: Math.max(0, score),
      headerChecks,
      infoLeakHeaders,
      rawHeaders: headersObj,
    };
  } catch (err) {
    clearTimeout(timer);
    httpReport = {
      reachable: false,
      error: err.name === 'AbortError' ? 'HTTP request timed out after 5s.' : err.message,
      postureScore: 0,
      headerChecks: [],
      infoLeakHeaders: [],
      rawHeaders: {},
    };
  }

  const tlsReport =
    parsedUrl.protocol === 'https:'
      ? await inspectTlsCertificate(hostname, port)
      : { available: false, reason: 'Target uses plain HTTP; TLS inspection applies to HTTPS origins.' };

  const dnsReport = await inspectDnsAndMailAuth(hostname);

  let portResults = [];
  if (checkPorts) {
    portResults = await Promise.all(
      SAFE_AUDIT_PORTS.map(async (item) => ({
        port: item.port,
        service: item.service,
        state: (await probePort(hostname, item.port)) ? 'OPEN' : 'CLOSED',
      }))
    );
  }

  return {
    target: parsedUrl.toString(),
    hostname,
    inspectedAt: new Date().toISOString(),
    http: httpReport,
    tls: tlsReport,
    dns: dnsReport,
    ports: portResults,
  };
}

