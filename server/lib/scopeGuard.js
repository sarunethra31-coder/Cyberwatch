import net from 'node:net';

const BLOCKED_METADATA_HOSTS = new Set([
  '169.254.169.254',
  'metadata.google.internal',
  'metadata.goog',
  '100.100.100.200',
]);

export function isPrivateOrLoopbackIp(ip) {
  if (!ip) return false;
  if (ip === '::1' || ip === '127.0.0.1' || ip.startsWith('127.')) return true;
  if (ip.startsWith('::ffff:')) {
    return isPrivateOrLoopbackIp(ip.slice(7));
  }
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return false; // Link-local metadata explicitly denied
  return false;
}

export function normalizeTargetUrl(rawTarget) {
  const trimmed = String(rawTarget || '').trim();
  if (!trimmed) {
    throw new Error('Target URL or hostname is required.');
  }
  const withProto = /^https?:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
  let parsed;
  try {
    parsed = new URL(withProto);
  } catch {
    throw new Error('Invalid target URL format.');
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('Only http:// and https:// targets are supported.');
  }
  return parsed;
}

/**
 * Enforces Objective #3: restricts active testing strictly to owned/loopback/RFC1918
 * environments or hosts explicitly registered and attested in the Authorized Scope allowlist.
 */
export function evaluateScopeAuthorization(rawTarget, authorizedScopeList = []) {
  const parsed = normalizeTargetUrl(rawTarget);
  const hostname = parsed.hostname.toLowerCase();

  if (BLOCKED_METADATA_HOSTS.has(hostname) || hostname.startsWith('169.254.')) {
    return {
      allowed: false,
      reason: 'Cloud metadata and link-local addresses (169.254.x.x) are unconditionally blocked.',
      parsed,
      hostname,
    };
  }

  const isLoopbackHost = hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1';
  const isIp = net.isIP(hostname) !== 0;
  const isPrivateIp = isIp && isPrivateOrLoopbackIp(hostname);

  const matchedEntry = authorizedScopeList.find((entry) => {
    if (!entry.attested) return false;
    const entryHost = String(entry.host || '').toLowerCase();
    return entryHost === hostname;
  });

  if (matchedEntry) {
    return {
      allowed: true,
      mode: 'ALLOWLIST_ATTESTED',
      scopeEntry: matchedEntry,
      parsed,
      hostname,
    };
  }

  if (isLoopbackHost || isPrivateIp) {
    return {
      allowed: true,
      mode: isLoopbackHost ? 'LOOPBACK_OWNED' : 'RFC1918_PRIVATE_LAB',
      scopeEntry: null,
      parsed,
      hostname,
    };
  }

  return {
    allowed: false,
    reason: `Host "${hostname}" is not in your attested Authorized Scope list and is not a local/private lab address. Register explicit written authorization in the Scope & Audit Trail tab first.`,
    parsed,
    hostname,
  };
}

