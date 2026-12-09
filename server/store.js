import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_DATA_DIR = path.resolve(__dirname, '../data');
const TMP_DATA_DIR = path.join(os.tmpdir(), 'cyberwatch-data');

function resolveWritableDataDir() {
  if (process.env.DATA_DIR) return process.env.DATA_DIR;
  if (process.env.VERCEL || process.env.AWS_LAMBDA_FUNCTION_NAME) return TMP_DATA_DIR;
  try {
    if (!fs.existsSync(DEFAULT_DATA_DIR)) {
      fs.mkdirSync(DEFAULT_DATA_DIR, { recursive: true });
    }
    fs.accessSync(DEFAULT_DATA_DIR, fs.constants.W_OK);
    return DEFAULT_DATA_DIR;
  } catch {
    return TMP_DATA_DIR;
  }
}

const DATA_DIR = resolveWritableDataDir();
const STATE_FILE = path.join(DATA_DIR, 'workbench-state.json');
const SECRET_FILE = path.join(DATA_DIR, '.session-secret');

let cachedSecret = null;

export function getSessionSecret() {
  if (process.env.SESSION_SECRET) return process.env.SESSION_SECRET;
  if (cachedSecret) return cachedSecret;

  // On Vercel serverless, all containers in the project share deterministic Vercel project metadata
  if (process.env.VERCEL || process.env.AWS_LAMBDA_FUNCTION_NAME) {
    const seed =
      process.env.VERCEL_PROJECT_PRODUCTION_URL ||
      process.env.VERCEL_GIT_REPO_ID ||
      process.env.VERCEL_URL ||
      'cyberwatch-serverless-runtime';
    cachedSecret = crypto.createHash('sha256').update(`cyberwatch:${seed}`).digest('hex');
    return cachedSecret;
  }

  ensureDataDir();
  if (fs.existsSync(SECRET_FILE)) {
    try {
      const existing = fs.readFileSync(SECRET_FILE, 'utf8').trim();
      if (existing.length >= 32) {
        cachedSecret = existing;
        return cachedSecret;
      }
    } catch {
      // regenerate
    }
  }
  cachedSecret = crypto.randomBytes(32).toString('hex');
  try {
    fs.writeFileSync(SECRET_FILE, cachedSecret, 'utf8');
  } catch {
    // non-fatal
  }
  return cachedSecret;
}

function createInitialState() {
  return {
    users: [],
    sessions: [],
    revokedSessionIds: [],
    projects: [],
    ingestedLogs: [],
    authorizedScope: [],
    vulnerabilities: [],
    logAnalyses: [],
    auditEvents: [],
  };
}

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

export function loadState() {
  ensureDataDir();
  if (!fs.existsSync(STATE_FILE)) {
    const initial = createInitialState();
    saveState(initial);
    return initial;
  }
  try {
    const raw = fs.readFileSync(STATE_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return {
      users: Array.isArray(parsed.users) ? parsed.users : [],
      sessions: Array.isArray(parsed.sessions) ? parsed.sessions : [],
      revokedSessionIds: Array.isArray(parsed.revokedSessionIds) ? parsed.revokedSessionIds : [],
      projects: Array.isArray(parsed.projects) ? parsed.projects : [],
      ingestedLogs: Array.isArray(parsed.ingestedLogs) ? parsed.ingestedLogs : [],
      authorizedScope: Array.isArray(parsed.authorizedScope) ? parsed.authorizedScope : [],
      vulnerabilities: Array.isArray(parsed.vulnerabilities) ? parsed.vulnerabilities : [],
      logAnalyses: Array.isArray(parsed.logAnalyses) ? parsed.logAnalyses : [],
      auditEvents: Array.isArray(parsed.auditEvents) ? parsed.auditEvents : [],
    };
  } catch {
    const fallback = createInitialState();
    saveState(fallback);
    return fallback;
  }
}

export function saveState(state) {
  ensureDataDir();
  const tmpFile = `${STATE_FILE}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(state, null, 2), 'utf8');
  fs.renameSync(tmpFile, STATE_FILE);
}

export function seedDefaultScopeForUser(user) {
  const state = loadState();
  const hasProtected = state.authorizedScope.some(
    (s) => s.userId === user.id && s.protected
  );
  if (hasProtected) return;

  const now = new Date().toISOString();
  state.authorizedScope.push(
    {
      id: `scope-${user.id}-loopback`,
      userId: user.id,
      target: 'http://127.0.0.1:4100',
      host: '127.0.0.1',
      environment: 'Local Loopback (127.0.0.1)',
      owner: user.name,
      attested: true,
      protected: true,
      addedAt: now,
      notes: 'Default local loopback target for owned services.',
    },
    {
      id: `scope-${user.id}-localhost`,
      userId: user.id,
      target: 'http://localhost:3000',
      host: 'localhost',
      environment: 'Localhost Development App',
      owner: user.name,
      attested: true,
      protected: false,
      addedAt: now,
      notes: 'Default localhost environment for local app testing.',
    }
  );
  saveState(state);
}

export function ensureUserInState(user) {
  if (!user || !user.id) return;
  const state = loadState();
  const exists = state.users.some((u) => u.id === user.id);
  if (!exists) {
    state.users.push({
      id: user.id,
      name: user.name,
      email: user.email,
      organization: user.organization || '',
      passwordHash: '',
      createdAt: user.createdAt || new Date().toISOString(),
    });
    saveState(state);
  }
  seedDefaultScopeForUser(user);
}

export function recordAuditEvent({ userId = null, category, action, target, outcome, detail }) {
  const state = loadState();
  const entry = {
    id: `evt-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    userId,
    timestamp: new Date().toISOString(),
    category,
    action,
    target: target || '-',
    outcome,
    detail,
  };
  state.auditEvents.unshift(entry);
  state.auditEvents = state.auditEvents.slice(0, 500);
  saveState(state);
  return entry;
}
