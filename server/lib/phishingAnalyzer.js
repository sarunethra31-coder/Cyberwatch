/**
 * Phishing & Email Header Analyzer + Analyst Triage Simulator.
 */

const SUSPICIOUS_TLDS = new Set(['xyz', 'top', 'click', 'tk', 'ml', 'ga', 'cf', 'gq', 'zip', 'mov', 'work', 'support']);
const SHORTENER_HOSTS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'ow.ly', 'is.gd', 'cutt.ly']);
const URGENCY_PATTERNS = [
  /verify your account/i,
  /suspended within \d+ hours/i,
  /immediate action required/i,
  /password expir(es|ing|ed)/i,
  /confirm your identity/i,
  /unusual sign-in/i,
  /click below to update/i,
  /wire transfer|invoice attached/i,
  /mfa (reset|token|bypass)/i,
];

function extractHeader(headersBlock, name) {
  const re = new RegExp(`^${name}:\\s*(.+?)(?=\\r?\\n[^\\s]|$)`, 'ims');
  const match = headersBlock.match(re);
  return match ? match[1].replace(/\r?\n\s+/g, ' ').trim() : '';
}

function extractEmailAddress(headerVal) {
  if (!headerVal) return '';
  const angle = headerVal.match(/<([^>]+@[^>]+)>/);
  if (angle) return angle[1].trim().toLowerCase();
  const plain = headerVal.match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  return plain ? plain[1].trim().toLowerCase() : '';
}

function domainOfEmail(email) {
  const parts = String(email || '').split('@');
  return parts.length === 2 ? parts[1].toLowerCase() : '';
}

export function analyzeEmailArtifact(rawEmail) {
  const text = String(rawEmail || '').trim();
  if (!text) {
    throw new Error('Provide raw email headers or .eml content to analyze.');
  }

  const splitIdx = text.search(/\r?\n\r?\n/);
  const headersBlock = splitIdx === -1 ? text : text.slice(0, splitIdx);
  const bodyBlock = splitIdx === -1 ? '' : text.slice(splitIdx + 2);

  const fromRaw = extractHeader(headersBlock, 'From');
  const replyToRaw = extractHeader(headersBlock, 'Reply-To');
  const returnPathRaw = extractHeader(headersBlock, 'Return-Path');
  const subjectRaw = extractHeader(headersBlock, 'Subject');
  const authResults = extractHeader(headersBlock, 'Authentication-Results');

  const fromEmail = extractEmailAddress(fromRaw);
  const replyToEmail = extractEmailAddress(replyToRaw);
  const returnPathEmail = extractEmailAddress(returnPathRaw);

  const fromDomain = domainOfEmail(fromEmail);
  const replyToDomain = domainOfEmail(replyToEmail);
  const returnPathDomain = domainOfEmail(returnPathEmail);

  const receivedMatches = headersBlock.match(/^Received:\s*.+$/gim) || [];

  const authStatus = {
    spf: (authResults.match(/spf=(pass|fail|softfail|neutral|none)/i) || [])[1]?.toLowerCase() || 'unknown',
    dkim: (authResults.match(/dkim=(pass|fail|none)/i) || [])[1]?.toLowerCase() || 'unknown',
    dmarc: (authResults.match(/dmarc=(pass|fail|none)/i) || [])[1]?.toLowerCase() || 'unknown',
  };

  const indicators = [];
  let riskScore = 0;

  const addIndicator = (severity, category, detail, points) => {
    indicators.push({ severity, category, detail, points });
    riskScore += points;
  };

  // Authentication header checks
  if (authStatus.spf === 'fail' || authStatus.spf === 'softfail') {
    addIndicator('High', 'Email Authentication', `SPF check returned "${authStatus.spf}" (unauthorized sending IP).`, 22);
  }
  if (authStatus.dkim === 'fail') {
    addIndicator('High', 'Email Authentication', 'DKIM cryptographic signature verification failed.', 20);
  }
  if (authStatus.dmarc === 'fail') {
    addIndicator('Critical', 'Email Authentication', 'DMARC alignment failed for sender domain.', 25);
  }

  // Domain alignment checks
  if (fromDomain && returnPathDomain && fromDomain !== returnPathDomain) {
    addIndicator(
      'Medium',
      'Sender Alignment',
      `From domain (${fromDomain}) differs from Return-Path domain (${returnPathDomain}).`,
      15
    );
  }
  if (fromDomain && replyToDomain && fromDomain !== replyToDomain) {
    addIndicator(
      'High',
      'Reply-To Spoofing',
      `Reply-To domain (${replyToDomain}) redirects replies away from From domain (${fromDomain}).`,
      22
    );
  }

  // Display name brand impersonation heuristic
  const displayName = fromRaw.replace(/<[^>]+>/, '').trim().toLowerCase();
  for (const brand of ['microsoft', 'google', 'paypal', 'okta', 'github', 'it helpdesk', 'hr payroll', 'security team']) {
    if (displayName.includes(brand) && fromDomain && !fromDomain.includes(brand.replace(/\s+/g, ''))) {
      addIndicator(
        'High',
        'Brand Impersonation',
        `Display name references "${brand}" while actual sender domain is "${fromDomain}".`,
        20
      );
      break;
    }
  }

  // URL Extraction & inspection
  const urlMatches = text.match(/https?:\/\/[^\s"'<>)\]]+/gi) || [];
  const uniqueUrls = Array.from(new Set(urlMatches));
  const inspectedUrls = [];

  for (const rawUrl of uniqueUrls) {
    const flags = [];
    let host = '';
    try {
      const u = new URL(rawUrl);
      host = u.hostname.toLowerCase();
      if (u.username || rawUrl.includes('@')) {
        flags.push('Contains @ credential/authority obfuscation');
        addIndicator('Critical', 'Deceptive URL', `URL uses "@" authority trick: ${rawUrl}`, 25);
      }
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
        flags.push('Direct IPv4 host');
        addIndicator('High', 'Deceptive URL', `URL points directly to raw IP address (${host}).`, 20);
      }
      if (host.includes('xn--')) {
        flags.push('Punycode IDN homograph');
        addIndicator('Critical', 'Homograph Attack', `URL uses punycode domain (${host}), common in lookalike attacks.`, 25);
      }
      const tld = host.split('.').pop();
      if (SUSPICIOUS_TLDS.has(tld)) {
        flags.push(`High-abuse TLD (.${tld})`);
        addIndicator('Medium', 'Suspicious TLD', `Domain ${host} uses high-risk TLD .${tld}.`, 12);
      }
      if (SHORTENER_HOSTS.has(host)) {
        flags.push('URL Shortener');
        addIndicator('Medium', 'Obfuscated Destination', `URL shortener (${host}) hides final landing target.`, 10);
      }
      if (u.protocol === 'http:') {
        flags.push('Cleartext HTTP');
      }
    } catch {
      flags.push('Malformed URL');
    }
    inspectedUrls.push({ url: rawUrl, host, flags });
  }

  // Social engineering / urgency phrasing
  const matchedPhrases = [];
  for (const re of URGENCY_PATTERNS) {
    const m = `${subjectRaw}\n${bodyBlock}`.match(re);
    if (m) matchedPhrases.push(m[0]);
  }
  if (matchedPhrases.length > 0) {
    addIndicator(
      'Medium',
      'Social Engineering',
      `Detected urgency/credential-harvesting cues: ${matchedPhrases.slice(0, 3).map((p) => `"${p}"`).join(', ')}.`,
      Math.min(20, matchedPhrases.length * 8)
    );
  }

  const cappedScore = Math.min(100, riskScore);
  const verdict =
    cappedScore >= 60 ? 'High-Risk Phishing' : cappedScore >= 25 ? 'Suspicious' : 'Likely Legitimate';

  return {
    metadata: {
      from: fromRaw || '(missing)',
      fromEmail: fromEmail || '(unknown)',
      fromDomain: fromDomain || '(unknown)',
      replyTo: replyToRaw || '(none)',
      returnPath: returnPathRaw || '(none)',
      subject: subjectRaw || '(no subject)',
      receivedHops: receivedMatches.length,
      authStatus,
    },
    riskScore: cappedScore,
    verdict,
    indicators,
    urls: inspectedUrls,
  };
}

