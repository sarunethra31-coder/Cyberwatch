import crypto from 'node:crypto';

export const SESSION_COOKIE_NAME = 'sd_session';
export const PROJECTS_COOKIE_NAME = 'sd_projects';
// 400 days (browser max cookie age), renewed on session check so login never expires until Log Out
export const SESSION_COOKIE_MAX_AGE_MS = 400 * 24 * 60 * 60 * 1000;

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, keyHex] = storedHash.split(':');
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derivedBuf = crypto.scryptSync(String(password), salt, 64);
  if (keyBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(keyBuf, derivedBuf);
}

export function generateSessionId() {
  return `ses-${Date.now()}-${crypto.randomBytes(6).toString('hex')}`;
}

export function generateSessionToken() {
  return crypto.randomBytes(32).toString('hex');
}

export function generateApiKey(projectMeta = null, secret = null) {
  if (projectMeta && secret) {
    const token = signPayload(
      {
        pid: projectMeta.id,
        uid: projectMeta.userId,
        name: projectMeta.name,
        nonce: crypto.randomBytes(6).toString('hex'),
      },
      secret
    );
    return `sd_live_${token}`;
  }
  return `sd_live_${crypto.randomBytes(20).toString('hex')}`;
}

export function verifyProjectApiKey(apiKey, secret) {
  if (!apiKey || typeof apiKey !== 'string' || !apiKey.startsWith('sd_live_')) return null;
  const body = apiKey.slice('sd_live_'.length);
  if (!body.includes('.')) return null;
  return verifySignedPayload(body, secret);
}

export function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

export function signPayload(payloadObj, secret) {
  const encoded = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', String(secret)).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifySignedPayload(token, secret) {
  if (!token || typeof token !== 'string' || !secret) return null;
  const dotIdx = token.indexOf('.');
  if (dotIdx <= 0) return null;
  const encoded = token.slice(0, dotIdx);
  const sig = token.slice(dotIdx + 1);
  if (!encoded || !sig) return null;

  const expectedSig = crypto.createHmac('sha256', String(secret)).update(encoded).digest('base64url');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expectedBuf.length) return null;
  if (!crypto.timingSafeEqual(sigBuf, expectedBuf)) return null;

  try {
    return JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

export function parseCookies(cookieHeader) {
  const cookies = {};
  if (!cookieHeader) return cookies;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    try {
      cookies[key] = decodeURIComponent(val);
    } catch {
      cookies[key] = val;
    }
  }
  return cookies;
}

function buildCookieString(name, value, { maxAgeMs = SESSION_COOKIE_MAX_AGE_MS, secure = false } = {}) {
  const maxAgeSec = Math.floor(maxAgeMs / 1000);
  const expires = new Date(Date.now() + maxAgeMs).toUTCString();
  const secureFlag = secure ? '; Secure' : '';
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax${secureFlag}; Max-Age=${maxAgeSec}; Expires=${expires}`;
}

function appendSetCookie(res, cookieStr) {
  const existing = res.getHeader('Set-Cookie');
  if (!existing) {
    res.setHeader('Set-Cookie', cookieStr);
  } else if (Array.isArray(existing)) {
    res.setHeader('Set-Cookie', [...existing, cookieStr]);
  } else {
    res.setHeader('Set-Cookie', [existing, cookieStr]);
  }
}

export function setPersistentSessionCookie(res, token, options = {}) {
  appendSetCookie(res, buildCookieString(SESSION_COOKIE_NAME, token, options));
}

export function setProjectsSyncCookie(res, token, options = {}) {
  appendSetCookie(res, buildCookieString(PROJECTS_COOKIE_NAME, token, options));
}

export function clearSessionCookie(res, { secure = false } = {}) {
  const secureFlag = secure ? '; Secure' : '';
  appendSetCookie(
    res,
    `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax${secureFlag}; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT`
  );
  appendSetCookie(
    res,
    `${PROJECTS_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax${secureFlag}; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT`
  );
}
