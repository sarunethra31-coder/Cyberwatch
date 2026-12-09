/**
 * Multi-format Security Log Parser & Threat Detection Engine.
 * Supports:
 *  - Nginx / Apache Combined Access Logs
 *  - Linux / OpenSSH auth.log
 *  - JSON / JSONL structured security events
 */

const DETECTION_RULES = [
  {
    id: 'SQLI_PROBE',
    name: 'SQL Injection Probe',
    severity: 'Critical',
    mitre: 'T1190',
    weight: 35,
    pattern:
      /(\bunion\b.*\bselect\b|\bselect\b.*\bfrom\b|'\s*or\s*['"]?1['"]?\s*=\s*['"]?1|sleep\s*\(|benchmark\s*\(|xp_cmdshell|information_schema|--\s*$|%27%20or%20)/i,
  },
  {
    id: 'XSS_PROBE',
    name: 'Cross-Site Scripting (XSS) Attempt',
    severity: 'High',
    mitre: 'T1059.007',
    weight: 25,
    pattern: /(<script\b|%3cscript|onerror\s*=|onload\s*=|javascript:|document\.cookie|alert\s*\()/i,
  },
  {
    id: 'PATH_TRAVERSAL',
    name: 'Path Traversal / Local File Inclusion',
    severity: 'High',
    mitre: 'T1083',
    weight: 28,
    pattern: /(\.\.\/|\.\.\\|%2e%2e%2f|%2e%2e\/|\/etc\/passwd|\/etc\/shadow|win\.ini|boot\.ini)/i,
  },
  {
    id: 'CMD_INJECTION',
    name: 'Command Injection Attempt',
    severity: 'Critical',
    mitre: 'T1059',
    weight: 35,
    pattern: /(;\s*(cat|ls|id|whoami|uname|curl|wget|nc|bash|sh)\b|\|\s*(whoami|id|cat|sh)\b|\$\([^)]+\))/i,
  },
  {
    id: 'SENSITIVE_PROBE',
    name: 'Sensitive File / Admin Endpoint Recon',
    severity: 'Medium',
    mitre: 'T1595.002',
    weight: 15,
    pattern: /(\/\.env\b|\/\.git\/|\/wp-login\.php|\/phpmyadmin|\/actuator\/env|\/config\.php\.bak|\/\.aws\/credentials)/i,
  },
  {
    id: 'SCANNER_UA',
    name: 'Automated Vulnerability Scanner User-Agent',
    severity: 'Medium',
    mitre: 'T1595',
    weight: 18,
    pattern: /\b(sqlmap|nikto|nmap|gobuster|dirbuster|wpscan|masscan|zgrab|hydra|nuclei)\b/i,
  },
  {
    id: 'SSH_AUTH_FAIL',
    name: 'SSH Authentication Failure',
    severity: 'Medium',
    mitre: 'T1110',
    weight: 12,
    pattern: /(Failed password for|Invalid user|authentication failure|Connection closed by authenticating user)/i,
  },
  {
    id: 'PRIV_ESC_SUDO',
    name: 'Privilege Escalation / Sudo Failure',
    severity: 'High',
    mitre: 'T1548',
    weight: 24,
    pattern: /(user NOT in sudoers|COMMAND=.*\/(bash|sh|su|python|nc)|PAM: Authentication failure for root)/i,
  },
];

const NGINX_RE =
  /^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^\s"]+)\s*([^"]*)"\s+(\d{3})\s+(\d+|-)\s*(?:"([^"]*)"\s+"([^"]*)")?/;
const SSH_RE =
  /^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s:]+)(?:\[\d+\])?:\s+(.*)$/;
const IPV4_RE = /\b(\d{1,3}(?:\.\d{1,3}){3})\b/;

function normalizeHourBucket(ts) {
  if (!ts) return 'Unknown';
  const isoMatch = String(ts).match(/(\d{2}):\d{2}:\d{2}/);
  if (isoMatch) return `${isoMatch[1]}:00`;
  return 'Unknown';
}

function parseLine(line, index) {
  const trimmed = line.trim();
  if (!trimmed) return null;

  // 1. JSON log line
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      const obj = JSON.parse(trimmed);
      const ip = obj.ip || obj.client_ip || obj.src_ip || obj.sourceIp || '0.0.0.0';
      const status = Number(obj.status || obj.statusCode || 0);
      const path = obj.path || obj.url || obj.uri || '';
      const ua = obj.userAgent || obj.user_agent || obj.ua || '';
      const ts = obj.timestamp || obj.time || obj.ts || '';
      return {
        lineNo: index + 1,
        format: 'json',
        ip,
        timestamp: ts,
        bucket: normalizeHourBucket(ts),
        method: obj.method || '-',
        target: path || obj.event || obj.message || '',
        status,
        userAgent: ua,
        raw: trimmed,
      };
    } catch {
      // fall through
    }
  }

  // 2. Nginx / Apache Combined
  const webMatch = trimmed.match(NGINX_RE);
  if (webMatch) {
    const [, ip, , ts, method, path, , statusStr, , , ua = ''] = webMatch;
    return {
      lineNo: index + 1,
      format: 'access',
      ip,
      timestamp: ts,
      bucket: normalizeHourBucket(ts),
      method,
      target: path,
      status: Number(statusStr),
      userAgent: ua,
      raw: trimmed,
    };
  }

  // 3. SSH / Syslog
  const sshMatch = trimmed.match(SSH_RE);
  if (sshMatch) {
    const [, ts, host, processName, msg] = sshMatch;
    const ipMatch = msg.match(IPV4_RE);
    return {
      lineNo: index + 1,
      format: 'syslog',
      ip: ipMatch ? ipMatch[1] : host,
      timestamp: ts,
      bucket: normalizeHourBucket(ts),
      method: processName,
      target: msg,
      status: /Failed|Invalid|NOT in sudoers/i.test(msg) ? 401 : 200,
      userAgent: '',
      raw: trimmed,
    };
  }

  // 4. Generic fallback line
  const ipMatch = trimmed.match(IPV4_RE);
  return {
    lineNo: index + 1,
    format: 'generic',
    ip: ipMatch ? ipMatch[1] : 'unknown',
    timestamp: '',
    bucket: 'Unknown',
    method: 'LOG',
    target: trimmed,
    status: 0,
    userAgent: '',
    raw: trimmed,
  };
}

export function analyzeLogs(rawText) {
  const lines = String(rawText || '').split(/\r?\n/);
  const parsedEvents = [];
  const ipStats = new Map();
  const ruleStats = new Map();
  const statusBuckets = { '2xx': 0, '3xx': 0, '4xx': 0, '5xx': 0, other: 0 };
  const timelineBuckets = new Map();
  const findings = [];

  for (let i = 0; i < lines.length; i += 1) {
    const evt = parseLine(lines[i], i);
    if (!evt) continue;
    parsedEvents.push(evt);

    // Status counting
    if (evt.status >= 200 && evt.status < 300) statusBuckets['2xx'] += 1;
    else if (evt.status >= 300 && evt.status < 400) statusBuckets['3xx'] += 1;
    else if (evt.status >= 400 && evt.status < 500) statusBuckets['4xx'] += 1;
    else if (evt.status >= 500 && evt.status < 600) statusBuckets['5xx'] += 1;
    else statusBuckets.other += 1;

    // Timeline
    const tb = timelineBuckets.get(evt.bucket) || { bucket: evt.bucket, total: 0, flagged: 0 };
    tb.total += 1;

    // IP stats
    const ipEntry = ipStats.get(evt.ip) || {
      ip: evt.ip,
      requests: 0,
      authFailures: 0,
      flaggedEvents: 0,
      riskScore: 0,
      rules: new Set(),
    };
    ipEntry.requests += 1;
    if (evt.status === 401 || evt.status === 403 || /Failed password|Invalid user/i.test(evt.raw)) {
      ipEntry.authFailures += 1;
    }

    // Match rules against target + userAgent + raw
    let decodedTarget = evt.target;
    try {
      decodedTarget = decodeURIComponent(evt.target);
    } catch {
      // keep raw
    }
    const inspectCorpus = `${evt.target} ${decodedTarget} ${evt.userAgent} ${evt.raw}`;
    const matchedRules = [];
    for (const rule of DETECTION_RULES) {
      if (rule.pattern.test(inspectCorpus)) {
        matchedRules.push({
          id: rule.id,
          name: rule.name,
          severity: rule.severity,
          mitre: rule.mitre,
        });
        ipEntry.rules.add(rule.name);
        ipEntry.riskScore += rule.weight;

        const rStat = ruleStats.get(rule.id) || {
          id: rule.id,
          name: rule.name,
          severity: rule.severity,
          mitre: rule.mitre,
          count: 0,
        };
        rStat.count += 1;
        ruleStats.set(rule.id, rStat);
      }
    }

    if (matchedRules.length > 0) {
      ipEntry.flaggedEvents += 1;
      tb.flagged += 1;
      findings.push({
        lineNo: evt.lineNo,
        timestamp: evt.timestamp,
        ip: evt.ip,
        method: evt.method,
        status: evt.status,
        target: evt.target,
        format: evt.format,
        severity: matchedRules.some((r) => r.severity === 'Critical')
          ? 'Critical'
          : matchedRules.some((r) => r.severity === 'High')
            ? 'High'
            : 'Medium',
        rules: matchedRules,
        raw: evt.raw,
      });
    }

    ipStats.set(evt.ip, ipEntry);
    timelineBuckets.set(evt.bucket, tb);
  }

  // Brute-force behavioral correlation across lines
  const bruteForceAlerts = [];
  for (const entry of ipStats.values()) {
    if (entry.authFailures >= 5) {
      entry.riskScore += entry.authFailures * 8;
      entry.rules.add('Brute-Force Threshold (>=5 failures)');
      bruteForceAlerts.push({
        ip: entry.ip,
        authFailures: entry.authFailures,
        totalRequests: entry.requests,
        severity: entry.authFailures >= 10 ? 'Critical' : 'High',
        recommendation: `Temporarily block ${entry.ip} at edge/firewall and verify account lockout logs.`,
      });
    }
  }

  const topIps = Array.from(ipStats.values())
    .map((e) => ({
      ip: e.ip,
      requests: e.requests,
      authFailures: e.authFailures,
      flaggedEvents: e.flaggedEvents,
      riskScore: Math.min(100, e.riskScore),
      rules: Array.from(e.rules),
    }))
    .sort((a, b) => b.riskScore - a.riskScore || b.requests - a.requests)
    .slice(0, 12);

  const severityCounts = { Critical: 0, High: 0, Medium: 0 };
  for (const f of findings) {
    severityCounts[f.severity] = (severityCounts[f.severity] || 0) + 1;
  }

  const timeline = Array.from(timelineBuckets.values()).sort((a, b) =>
    a.bucket.localeCompare(b.bucket)
  );

  return {
    summary: {
      totalLines: lines.length,
      parsedEvents: parsedEvents.length,
      flaggedEvents: findings.length,
      uniqueIps: ipStats.size,
      bruteForceIps: bruteForceAlerts.length,
      severityCounts,
      statusBuckets,
    },
    rulesTriggered: Array.from(ruleStats.values()).sort((a, b) => b.count - a.count),
    bruteForceAlerts,
    topIps,
    timeline,
    findings: findings.slice(0, 150),
  };
}

