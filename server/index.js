import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  loadState,
  saveState,
  seedDefaultScopeForUser,
  ensureUserInState,
  getSessionSecret,
  recordAuditEvent,
} from './store.js';
import {
  SESSION_COOKIE_NAME,
  PROJECTS_COOKIE_NAME,
  hashPassword,
  verifyPassword,
  generateSessionId,
  generateApiKey,
  verifyProjectApiKey,
  hashToken,
  signPayload,
  verifySignedPayload,
  parseCookies,
  setPersistentSessionCookie,
  setProjectsSyncCookie,
  clearSessionCookie,
} from './lib/auth.js';
import { evaluateScopeAuthorization } from './lib/scopeGuard.js';
import { analyzeLogs } from './lib/logAnalyzer.js';
import { inspectAuthorizedTarget } from './lib/targetInspector.js';
import { calculateCVSS31 } from './lib/cvss.js';
import { scanPackageManifest } from './lib/vulnScanner.js';
import { analyzeEmailArtifact } from './lib/phishingAnalyzer.js';
import { PHISHING_TRAINING_SCENARIOS } from './samples/samples.js';
import {
  securityHeadersMiddleware,
  createRateLimiter,
  evaluateDefensiveProbe,
} from './middleware/security.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const DIST_DIR = path.join(ROOT_DIR, 'dist');
const DOCS_DIR = path.join(ROOT_DIR, 'docs');

function sanitizeUser(user) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    organization: user.organization || '',
    createdAt: user.createdAt,
  };
}

function getAuthenticatedSession(req) {
  const cookies = parseCookies(req.headers.cookie || '');
  const rawToken = cookies[SESSION_COOKIE_NAME];
  if (!rawToken) return null;

  const secret = getSessionSecret();
  const state = loadState();

  // 1. Stateless HMAC-SHA256 signed token (works across all serverless containers)
  const signed = verifySignedPayload(rawToken, secret);
  if (signed && signed.sid && signed.user?.id) {
    if (state.revokedSessionIds.includes(signed.sid)) {
      return null;
    }
    ensureUserInState(signed.user);
    return {
      user: signed.user,
      session: {
        id: signed.sid,
        createdAt: signed.iat ? new Date(signed.iat).toISOString() : new Date().toISOString(),
        expiresAt: null,
      },
      rawToken,
      cookies,
    };
  }

  // 2. Fallback for legacy random opaque session tokens on persistent disk
  const tokenHash = hashToken(rawToken);
  const session = state.sessions.find((s) => s.tokenHash === tokenHash);
  if (!session) return null;

  const user = state.users.find((u) => u.id === session.userId);
  if (!user) return null;
  return { user, session, rawToken, cookies };
}

function syncProjectsCookie(res, req, userId) {
  const state = loadState();
  const userProjects = state.projects
    .filter((p) => p.userId === userId)
    .slice(0, 8)
    .map((p) => ({
      id: p.id,
      userId: p.userId,
      name: p.name,
      stack: p.stack,
      baseUrl: p.baseUrl,
      environment: p.environment,
      apiKey: p.apiKey,
      createdAt: p.createdAt,
    }));
  const signed = signPayload({ uid: userId, projects: userProjects }, getSessionSecret());
  setProjectsSyncCookie(res, signed, { secure: isHttpsRequest(req) });
}

function rehydrateProjectsFromCookie(req, userId) {
  const cookies = parseCookies(req.headers.cookie || '');
  const raw = cookies[PROJECTS_COOKIE_NAME];
  if (!raw) return;
  const parsed = verifySignedPayload(raw, getSessionSecret());
  if (!parsed || parsed.uid !== userId || !Array.isArray(parsed.projects)) return;

  const state = loadState();
  let changed = false;
  for (const proj of parsed.projects) {
    if (!state.projects.some((p) => p.id === proj.id)) {
      state.projects.push(proj);
      changed = true;
    }
  }
  if (changed) saveState(state);
}

function requireAuth(req, res, next) {
  const auth = getAuthenticatedSession(req);
  if (!auth) {
    res.status(401).json({ error: 'Authentication required. Please sign in.' });
    return;
  }
  rehydrateProjectsFromCookie(req, auth.user.id);
  req.user = auth.user;
  req.session = auth.session;
  next();
}

function formatCombinedTimestamp(date = new Date()) {
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const dd = String(date.getUTCDate()).padStart(2, '0');
  const mmm = months[date.getUTCMonth()];
  const yyyy = date.getUTCFullYear();
  const hh = String(date.getUTCHours()).padStart(2, '0');
  const mm = String(date.getUTCMinutes()).padStart(2, '0');
  const ss = String(date.getUTCSeconds()).padStart(2, '0');
  return `${dd}/${mmm}/${yyyy}:${hh}:${mm}:${ss} +0000`;
}

const SKIP_TELEMETRY_PATHS = new Set([
  '/api/health',
  '/api/auth/me',
  '/api/ingest/logs',
  '/api/logs/history',
  '/api/overview',
  '/api/projects',
  '/api/scope',
  '/api/vulnerabilities',
  '/api/phishing/scenarios',
  '/api/cvss/calculate',
]);

function recordWorkbenchHttpLog(req, res, next) {
  res.on('finish', () => {
    const uid = req.user?.id;
    if (!uid) return;
    const reqPath = (req.originalUrl || req.url || '').split('?')[0];
    if (!reqPath.startsWith('/api')) return;
    if (req.method === 'GET' && SKIP_TELEMETRY_PATHS.has(reqPath) && res.statusCode < 400) return;
    // Do not duplicate logs when simply auto-analyzing the live buffer
    if (reqPath === '/api/logs/analyze' && req.body?.saveHistory === false) return;

    let loggedTarget = req.originalUrl || req.url;
    if (reqPath === '/api/defense/probe' && req.body?.payload) {
      loggedTarget = `${reqPath}?payload=${encodeURIComponent(String(req.body.payload).slice(0, 120))}`;
    } else if (reqPath === '/api/audit/inspect' && req.body?.target) {
      loggedTarget = `${reqPath}?target=${encodeURIComponent(String(req.body.target).slice(0, 120))}`;
    }

    const clientIp = (req.ip || '127.0.0.1').replace(/^::ffff:/, '');
    const ua = String(req.headers['user-agent'] || 'CyberWatch-Web').replace(/"/g, "'").slice(0, 120);
    const ts = formatCombinedTimestamp();
    const rawLine = `${clientIp} - ${req.user.email} [${ts}] "${req.method} ${loggedTarget} HTTP/1.1" ${res.statusCode} 0 "-" "${ua}"`;

    try {
      const state = loadState();
      state.ingestedLogs.unshift({
        id: `ing-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        userId: uid,
        projectId: 'workbench-telemetry',
        projectName: 'Workbench Activity Log',
        source: 'Workbench HTTP',
        receivedAt: new Date().toISOString(),
        raw: rawLine,
      });
      state.ingestedLogs = state.ingestedLogs.slice(0, 2000);
      saveState(state);
    } catch {
      // non-fatal telemetry write error
    }
  });
  next();
}

function isHttpsRequest(req) {
  return Boolean(req.secure || req.headers['x-forwarded-proto'] === 'https');
}

export function createApp() {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use(securityHeadersMiddleware);
  app.use(express.json({ limit: '2mb' }));
  app.use('/api', createRateLimiter({ maxRequests: 200, windowMs: 60_000 }));
  app.use('/api', recordWorkbenchHttpLog);

  // Public health check
  app.get('/api/health', (req, res) => {
    res.json({
      status: 'operational',
      service: 'CyberWatch Cybersecurity Operations Workbench',
      timestamp: new Date().toISOString(),
      controls: {
        cspEnabled: true,
        rateLimiting: '200 req/min',
        scopeGuard: 'Strict Owned/Allowlisted Only',
        sessionPersistence: 'Always active until Log Out',
        xPoweredByRemoved: true,
      },
    });
  });

  // ---------------------------------------------------------
  // Authentication & Persistent Sessions
  // ---------------------------------------------------------
  app.get('/api/auth/me', (req, res) => {
    const auth = getAuthenticatedSession(req);
    if (!auth) {
      res.json({ authenticated: false, user: null });
      return;
    }
    // Refresh persistent cookie so browser never expires the login until explicit logout
    setPersistentSessionCookie(res, auth.rawToken, { secure: isHttpsRequest(req) });
    res.json({
      authenticated: true,
      user: sanitizeUser(auth.user),
      session: {
        id: auth.session.id,
        createdAt: auth.session.createdAt,
        expiresAt: null,
      },
    });
  });

  app.post('/api/auth/register', (req, res) => {
    const { name, email, password, organization } = req.body || {};
    const cleanName = String(name || '').trim();
    const cleanEmail = String(email || '').trim().toLowerCase();
    const rawPassword = String(password || '');

    if (!cleanName || cleanName.length < 2) {
      res.status(400).json({ error: 'Full name (at least 2 characters) is required.' });
      return;
    }
    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      res.status(400).json({ error: 'A valid email address is required.' });
      return;
    }
    if (rawPassword.length < 8) {
      res.status(400).json({ error: 'Password must be at least 8 characters.' });
      return;
    }

    const state = loadState();
    if (state.users.some((u) => u.email === cleanEmail)) {
      res.status(409).json({ error: 'An account with this email already exists.' });
      return;
    }

    const now = new Date().toISOString();
    const user = {
      id: `usr-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      name: cleanName.slice(0, 60),
      email: cleanEmail,
      organization: String(organization || '').trim().slice(0, 80),
      passwordHash: hashPassword(rawPassword),
      createdAt: now,
    };

    const sessionId = generateSessionId();
    const rawToken = signPayload(
      { sid: sessionId, user: sanitizeUser(user), iat: Date.now() },
      getSessionSecret()
    );
    const session = {
      id: sessionId,
      userId: user.id,
      tokenHash: hashToken(rawToken),
      createdAt: now,
      expiresAt: null,
      userAgent: String(req.headers['user-agent'] || '').slice(0, 120),
    };

    state.users.push(user);
    state.sessions.push(session);
    saveState(state);

    seedDefaultScopeForUser(user);
    recordAuditEvent({
      userId: user.id,
      category: 'AUTH',
      action: 'ACCOUNT_REGISTERED',
      target: user.email,
      outcome: 'ALLOWED',
      detail: 'Created user workspace and issued persistent session (valid until logout).',
    });

    setPersistentSessionCookie(res, rawToken, { secure: isHttpsRequest(req) });
    req.user = user;
    res.status(201).json({
      authenticated: true,
      user: sanitizeUser(user),
      session: { id: session.id, createdAt: session.createdAt, expiresAt: session.expiresAt },
    });
  });

  app.post('/api/auth/login', (req, res) => {
    const { email, password } = req.body || {};
    const cleanEmail = String(email || '').trim().toLowerCase();
    const rawPassword = String(password || '');

    const state = loadState();
    const user = state.users.find((u) => u.email === cleanEmail);
    if (!user || !verifyPassword(rawPassword, user.passwordHash)) {
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    const now = new Date().toISOString();
    const sessionId = generateSessionId();
    const rawToken = signPayload(
      { sid: sessionId, user: sanitizeUser(user), iat: Date.now() },
      getSessionSecret()
    );
    const session = {
      id: sessionId,
      userId: user.id,
      tokenHash: hashToken(rawToken),
      createdAt: now,
      expiresAt: null,
      userAgent: String(req.headers['user-agent'] || '').slice(0, 120),
    };

    state.sessions.push(session);
    saveState(state);

    recordAuditEvent({
      userId: user.id,
      category: 'AUTH',
      action: 'SESSION_LOGIN',
      target: user.email,
      outcome: 'ALLOWED',
      detail: 'Signed in with persistent session (active until Log Out).',
    });

    setPersistentSessionCookie(res, rawToken, { secure: isHttpsRequest(req) });
    req.user = user;
    res.json({
      authenticated: true,
      user: sanitizeUser(user),
      session: { id: session.id, createdAt: session.createdAt, expiresAt: session.expiresAt },
    });
  });

  app.post('/api/auth/logout', (req, res) => {
    const auth = getAuthenticatedSession(req);
    if (auth) {
      req.user = auth.user;
      const state = loadState();
      state.sessions = state.sessions.filter((s) => s.id !== auth.session.id);
      if (!state.revokedSessionIds.includes(auth.session.id)) {
        state.revokedSessionIds.unshift(auth.session.id);
        state.revokedSessionIds = state.revokedSessionIds.slice(0, 500);
      }
      saveState(state);
      recordAuditEvent({
        userId: auth.user.id,
        category: 'AUTH',
        action: 'SESSION_LOGOUT',
        target: auth.user.email,
        outcome: 'ALLOWED',
        detail: 'Explicit user logout; persistent session revoked.',
      });
    }
    clearSessionCookie(res, { secure: isHttpsRequest(req) });
    res.json({ ok: true });
  });

  // ---------------------------------------------------------
  // External Software Live Log Ingestion (API-Key Authenticated)
  // ---------------------------------------------------------
  app.post('/api/ingest/logs', (req, res) => {
    const headerKey = req.headers['x-api-key'];
    const authHeader = String(req.headers.authorization || '');
    const bearerKey = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : '';
    const apiKey = String(headerKey || bearerKey || '').trim();

    if (!apiKey) {
      res.status(401).json({ error: 'Missing x-api-key or Authorization: Bearer <apiKey> header.' });
      return;
    }

    const state = loadState();
    let project = state.projects.find((p) => p.apiKey === apiKey);
    if (!project) {
      const verifiedKey = verifyProjectApiKey(apiKey, getSessionSecret());
      if (verifiedKey && verifiedKey.pid && verifiedKey.uid) {
        project = {
          id: verifiedKey.pid,
          userId: verifiedKey.uid,
          name: verifiedKey.name || 'Connected Software',
          stack: 'External App',
          baseUrl: '',
          environment: 'Production',
          apiKey,
          createdAt: new Date().toISOString(),
        };
        state.projects.push(project);
      }
    }
    if (!project) {
      res.status(403).json({ error: 'Invalid software ingestion API key.' });
      return;
    }

    const { lines, rawLog, source } = req.body || {};
    let normalizedLines = [];
    if (Array.isArray(lines)) {
      normalizedLines = lines.map((item) => (typeof item === 'string' ? item : JSON.stringify(item)));
    } else if (typeof lines === 'string') {
      normalizedLines = lines.split(/\r?\n/);
    } else if (typeof rawLog === 'string') {
      normalizedLines = rawLog.split(/\r?\n/);
    } else if (req.body && typeof req.body === 'object') {
      normalizedLines = [JSON.stringify(req.body)];
    }

    normalizedLines = normalizedLines.map((l) => l.trim()).filter(Boolean).slice(0, 500);
    if (normalizedLines.length === 0) {
      res.status(400).json({ error: 'No log lines provided in request body (use "lines" or "rawLog").' });
      return;
    }

    const receivedAt = new Date().toISOString();
    const sourceLabel = String(source || project.name).slice(0, 60);
    const analysis = analyzeLogs(normalizedLines.join('\n'));

    for (const line of normalizedLines) {
      state.ingestedLogs.unshift({
        id: `ing-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        userId: project.userId,
        projectId: project.id,
        projectName: project.name,
        source: sourceLabel,
        receivedAt,
        raw: line,
      });
    }
    state.ingestedLogs = state.ingestedLogs.slice(0, 2000);
    saveState(state);

    recordAuditEvent({
      userId: project.userId,
      category: 'INGESTION',
      action: 'SOFTWARE_LOGS_RECEIVED',
      target: project.name,
      outcome: analysis.summary.flaggedEvents > 0 ? 'FLAGGED' : 'ALLOWED',
      detail: `Ingested ${normalizedLines.length} lines from ${sourceLabel}; ${analysis.summary.flaggedEvents} flagged immediately.`,
    });

    res.status(202).json({
      accepted: normalizedLines.length,
      projectId: project.id,
      projectName: project.name,
      flaggedEvents: analysis.summary.flaggedEvents,
    });
  });

  // ---------------------------------------------------------
  // Authenticated Workbench Routes (Per-User Isolated)
  // ---------------------------------------------------------
  app.get('/api/overview', requireAuth, (req, res) => {
    const state = loadState();
    const uid = req.user.id;
    const projects = state.projects.filter((p) => p.userId === uid);
    const scope = state.authorizedScope.filter((s) => s.userId === uid);
    const vulns = state.vulnerabilities.filter((v) => v.userId === uid);
    const openVulns = vulns.filter((v) => v.status === 'Open' || v.status === 'Triaged');
    const highRiskOpen = openVulns.filter((v) => v.severity === 'Critical' || v.severity === 'High');
    const logAnalyses = state.logAnalyses.filter((l) => l.userId === uid);
    const ingestedLogs = state.ingestedLogs.filter((l) => l.userId === uid);
    const events = state.auditEvents.filter((e) => e.userId === uid);

    res.json({
      projectsCount: projects.length,
      authorizedScopeCount: scope.length,
      totalVulnerabilities: vulns.length,
      openVulnerabilities: openVulns.length,
      highRiskOpen: highRiskOpen.length,
      savedLogAnalysesCount: logAnalyses.length,
      ingestedLogCount: ingestedLogs.length,
      recentAnalyses: logAnalyses.slice(0, 5),
      recentEvents: events.slice(0, 12),
    });
  });

  // Registered Software Projects
  app.get('/api/projects', requireAuth, (req, res) => {
    const state = loadState();
    const uid = req.user.id;
    const projects = state.projects
      .filter((p) => p.userId === uid)
      .map((p) => ({
        ...p,
        ingestedCount: state.ingestedLogs.filter((l) => l.userId === uid && l.projectId === p.id).length,
      }));
    res.json({ projects });
  });

  app.post('/api/projects', requireAuth, (req, res) => {
    const { name, stack, baseUrl, environment, addToScope, attested } = req.body || {};
    const cleanName = String(name || '').trim();
    if (!cleanName) {
      res.status(400).json({ error: 'Software / application name is required.' });
      return;
    }

    const state = loadState();
    const uid = req.user.id;
    const cleanUrl = String(baseUrl || '').trim();
    const projectId = `prj-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const project = {
      id: projectId,
      userId: uid,
      name: cleanName.slice(0, 80),
      stack: String(stack || 'Web / API').trim().slice(0, 60),
      baseUrl: cleanUrl.slice(0, 160),
      environment: String(environment || 'Production / Staging').trim().slice(0, 60),
      apiKey: generateApiKey({ id: projectId, userId: uid, name: cleanName.slice(0, 80) }, getSessionSecret()),
      createdAt: new Date().toISOString(),
    };

    state.projects.unshift(project);

    if (addToScope && cleanUrl) {
      if (!attested) {
        res.status(400).json({ error: 'Authorization attestation is required to add base URL to Scope.' });
        return;
      }
      try {
        const check = evaluateScopeAuthorization(cleanUrl, []);
        if (check.hostname === '169.254.169.254' || check.hostname.startsWith('169.254.')) {
          res.status(403).json({ error: check.reason });
          return;
        }
        state.authorizedScope.push({
          id: `scope-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
          userId: uid,
          target: check.parsed.origin,
          host: check.hostname,
          environment: `${project.name} (${project.environment})`,
          owner: req.user.name,
          attested: true,
          protected: false,
          addedAt: new Date().toISOString(),
          notes: `Auto-registered from software project "${project.name}".`,
        });
      } catch (err) {
        res.status(400).json({ error: err.message });
        return;
      }
    }

    saveState(state);
    syncProjectsCookie(res, req, uid);
    recordAuditEvent({
      userId: uid,
      category: 'PROJECT',
      action: 'SOFTWARE_REGISTERED',
      target: project.name,
      outcome: 'ALLOWED',
      detail: `Registered "${project.name}" (${project.stack}) with dedicated log ingestion key.`,
    });

    res.status(201).json({ project });
  });

  app.post('/api/projects/:id/rotate-key', requireAuth, (req, res) => {
    const state = loadState();
    const project = state.projects.find((p) => p.id === req.params.id && p.userId === req.user.id);
    if (!project) {
      res.status(404).json({ error: 'Software project not found.' });
      return;
    }
    project.apiKey = generateApiKey(project, getSessionSecret());
    saveState(state);
    syncProjectsCookie(res, req, req.user.id);
    recordAuditEvent({
      userId: req.user.id,
      category: 'PROJECT',
      action: 'API_KEY_ROTATED',
      target: project.name,
      outcome: 'ALLOWED',
      detail: `Rotated ingestion API key for ${project.name}.`,
    });
    res.json({ project });
  });

  app.delete('/api/projects/:id', requireAuth, (req, res) => {
    const state = loadState();
    const idx = state.projects.findIndex((p) => p.id === req.params.id && p.userId === req.user.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Software project not found.' });
      return;
    }
    const [removed] = state.projects.splice(idx, 1);
    state.ingestedLogs = state.ingestedLogs.filter((l) => l.projectId !== removed.id);
    saveState(state);
    syncProjectsCookie(res, req, req.user.id);
    recordAuditEvent({
      userId: req.user.id,
      category: 'PROJECT',
      action: 'SOFTWARE_REMOVED',
      target: removed.name,
      outcome: 'ALLOWED',
      detail: `Removed software project "${removed.name}" and its ingested log buffer.`,
    });
    res.json({ ok: true });
  });

  // Live Ingested Logs (User's software stream)
  app.get('/api/ingest/logs', requireAuth, (req, res) => {
    const state = loadState();
    const { projectId } = req.query;
    let logs = state.ingestedLogs.filter((l) => l.userId === req.user.id);
    if (projectId && projectId !== 'ALL') {
      logs = logs.filter((l) => l.projectId === projectId);
    }
    res.json({ logs: logs.slice(0, 500) });
  });

  app.delete('/api/ingest/logs', requireAuth, (req, res) => {
    const state = loadState();
    const { projectId } = req.query;
    if (projectId && projectId !== 'ALL') {
      state.ingestedLogs = state.ingestedLogs.filter(
        (l) => !(l.userId === req.user.id && l.projectId === projectId)
      );
    } else {
      state.ingestedLogs = state.ingestedLogs.filter((l) => l.userId !== req.user.id);
    }
    saveState(state);
    res.json({ ok: true });
  });

  // Log Analyzer
  app.get('/api/logs/history', requireAuth, (req, res) => {
    const state = loadState();
    res.json({ analyses: state.logAnalyses.filter((a) => a.userId === req.user.id) });
  });

  app.post('/api/logs/analyze', requireAuth, (req, res) => {
    const { rawLog, label, projectId, saveHistory = true } = req.body || {};
    if (!rawLog || typeof rawLog !== 'string' || !rawLog.trim()) {
      res.status(400).json({ error: 'Log input text cannot be empty.' });
      return;
    }

    const result = analyzeLogs(rawLog);
    if (!saveHistory) {
      res.json({ savedId: null, ...result });
      return;
    }

    const state = loadState();
    const project = projectId
      ? state.projects.find((p) => p.id === projectId && p.userId === req.user.id)
      : null;

    const saved = {
      id: `log-${Date.now()}`,
      userId: req.user.id,
      projectId: project ? project.id : null,
      projectName: project ? project.name : 'Manual Upload / Live Stream',
      label: String(label || (project ? `${project.name} Logs` : 'Software Log Batch')).slice(0, 80),
      analyzedAt: new Date().toISOString(),
      summary: result.summary,
      bruteForceAlerts: result.bruteForceAlerts,
      rawLog: rawLog.slice(0, 30000),
      result,
    };
    state.logAnalyses.unshift(saved);
    state.logAnalyses = state.logAnalyses.slice(0, 40);
    saveState(state);

    recordAuditEvent({
      userId: req.user.id,
      category: 'LOG_ANALYZER',
      action: 'LOG_BATCH_ANALYZED',
      target: saved.label,
      outcome: result.summary.flaggedEvents > 0 ? 'FLAGGED' : 'ALLOWED',
      detail: `Parsed ${result.summary.parsedEvents} events; flagged ${result.summary.flaggedEvents} threats across ${result.summary.uniqueIps} unique IPs.`,
    });

    res.json({ savedId: saved.id, ...result });
  });

  // Authorized Scope & Target Inspector
  app.get('/api/scope', requireAuth, (req, res) => {
    const state = loadState();
    res.json({
      targets: state.authorizedScope.filter((s) => s.userId === req.user.id),
      events: state.auditEvents.filter((e) => e.userId === req.user.id),
    });
  });

  app.post('/api/scope', requireAuth, (req, res) => {
    const { target, environment, owner, attested, notes } = req.body || {};
    if (!attested) {
      res.status(400).json({
        error: 'Explicit written authorization attestation is required before adding a target.',
      });
      return;
    }

    let host = '';
    let normalizedTarget = '';
    try {
      const check = evaluateScopeAuthorization(target, []);
      host = check.hostname;
      normalizedTarget = check.parsed.origin;
      if (host === '169.254.169.254' || host.startsWith('169.254.')) {
        res.status(403).json({ error: check.reason });
        return;
      }
    } catch (err) {
      res.status(400).json({ error: err.message });
      return;
    }

    const state = loadState();
    const entry = {
      id: `scope-${Date.now()}-${Math.random().toString(36).slice(2, 5)}`,
      userId: req.user.id,
      target: normalizedTarget,
      host,
      environment: String(environment || 'Owned Software Environment').slice(0, 80),
      owner: String(owner || req.user.name).slice(0, 60),
      attested: true,
      protected: false,
      addedAt: new Date().toISOString(),
      notes: String(notes || '').slice(0, 200),
    };
    state.authorizedScope.push(entry);
    saveState(state);

    recordAuditEvent({
      userId: req.user.id,
      category: 'SCOPE',
      action: 'AUTHORIZED_TARGET_ADDED',
      target: normalizedTarget,
      outcome: 'ALLOWED',
      detail: `Owner "${entry.owner}" attested authorization for "${entry.environment}".`,
    });

    res.status(201).json({ entry });
  });

  app.delete('/api/scope/:id', requireAuth, (req, res) => {
    const state = loadState();
    const idx = state.authorizedScope.findIndex(
      (s) => s.id === req.params.id && s.userId === req.user.id
    );
    if (idx === -1) {
      res.status(404).json({ error: 'Scope entry not found.' });
      return;
    }
    if (state.authorizedScope[idx].protected) {
      res.status(400).json({ error: 'Default loopback entry cannot be deleted.' });
      return;
    }
    const [removed] = state.authorizedScope.splice(idx, 1);
    saveState(state);
    recordAuditEvent({
      userId: req.user.id,
      category: 'SCOPE',
      action: 'AUTHORIZED_TARGET_REMOVED',
      target: removed.target,
      outcome: 'ALLOWED',
      detail: `Removed target ${removed.host} from authorized testing scope.`,
    });
    res.json({ ok: true });
  });

  app.post('/api/audit/inspect', requireAuth, async (req, res) => {
    const { target, checkPorts = true } = req.body || {};
    const state = loadState();
    const userScope = state.authorizedScope.filter((s) => s.userId === req.user.id);

    let scopeEval;
    try {
      scopeEval = evaluateScopeAuthorization(target, userScope);
    } catch (err) {
      res.status(400).json({ error: err.message });
      return;
    }

    if (!scopeEval.allowed) {
      recordAuditEvent({
        userId: req.user.id,
        category: 'SCOPE_GUARD',
        action: 'UNAUTHORIZED_TARGET_BLOCKED',
        target: scopeEval.hostname,
        outcome: 'BLOCKED',
        detail: scopeEval.reason,
      });
      res.status(403).json({
        error: scopeEval.reason,
        scopeBlocked: true,
      });
      return;
    }

    const report = await inspectAuthorizedTarget(scopeEval.parsed, { checkPorts: Boolean(checkPorts) });
    recordAuditEvent({
      userId: req.user.id,
      category: 'TARGET_AUDIT',
      action: 'AUTHORIZED_INSPECTION_RUN',
      target: scopeEval.parsed.toString(),
      outcome: 'ALLOWED',
      detail: `Scope mode: ${scopeEval.mode}. HTTP posture score: ${report.http.postureScore}/100.`,
    });

    res.json({
      scopeMode: scopeEval.mode,
      ...report,
    });
  });

  // Vulnerabilities, CVSS 3.1 & Dependency Scanner
  app.get('/api/vulnerabilities', requireAuth, (req, res) => {
    const state = loadState();
    res.json({
      vulnerabilities: state.vulnerabilities.filter((v) => v.userId === req.user.id),
    });
  });

  app.post('/api/vulnerabilities', requireAuth, (req, res) => {
    const { title, asset, cve, metrics, vector, status, remediation } = req.body || {};
    if (!title || !asset) {
      res.status(400).json({ error: 'Finding title and affected asset are required.' });
      return;
    }
    let cvss;
    try {
      cvss = calculateCVSS31(metrics || vector || 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N');
    } catch (err) {
      res.status(400).json({ error: err.message });
      return;
    }

    const state = loadState();
    const userVulnCount = state.vulnerabilities.filter((v) => v.userId === req.user.id).length;
    const item = {
      id: `VULN-${100 + userVulnCount + 1}`,
      userId: req.user.id,
      title: String(title).slice(0, 140),
      asset: String(asset).slice(0, 100),
      cve: String(cve || 'Internal').slice(0, 32),
      vector: cvss.vector,
      score: cvss.score,
      severity: cvss.severity,
      status: ['Open', 'Triaged', 'Mitigated', 'Verified'].includes(status) ? status : 'Open',
      remediation: String(remediation || '').slice(0, 300),
      updatedAt: new Date().toISOString(),
    };
    state.vulnerabilities.unshift(item);
    saveState(state);

    recordAuditEvent({
      userId: req.user.id,
      category: 'VULNERABILITY',
      action: 'FINDING_LOGGED',
      target: item.asset,
      outcome: 'ALLOWED',
      detail: `Logged ${item.id} (${item.severity} ${item.score}): ${item.title}`,
    });

    res.status(201).json({ item });
  });

  app.patch('/api/vulnerabilities/:id', requireAuth, (req, res) => {
    const { id } = req.params;
    const { status } = req.body || {};
    if (!['Open', 'Triaged', 'Mitigated', 'Verified'].includes(status)) {
      res.status(400).json({ error: 'Invalid status transition.' });
      return;
    }
    const state = loadState();
    const item = state.vulnerabilities.find((v) => v.id === id && v.userId === req.user.id);
    if (!item) {
      res.status(404).json({ error: 'Finding not found.' });
      return;
    }
    item.status = status;
    item.updatedAt = new Date().toISOString();
    saveState(state);
    recordAuditEvent({
      userId: req.user.id,
      category: 'VULNERABILITY',
      action: 'FINDING_STATUS_UPDATED',
      target: item.id,
      outcome: 'ALLOWED',
      detail: `Transitioned ${item.id} to "${status}".`,
    });
    res.json({ item });
  });

  app.post('/api/cvss/calculate', requireAuth, (req, res) => {
    try {
      const result = calculateCVSS31(req.body?.metrics || req.body?.vector);
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  app.post('/api/vulnerabilities/scan-manifest', requireAuth, (req, res) => {
    try {
      const report = scanPackageManifest(req.body?.manifest);
      recordAuditEvent({
        userId: req.user.id,
        category: 'DEPENDENCY_AUDIT',
        action: 'MANIFEST_SCANNED',
        target: report.projectName,
        outcome: report.vulnerableCount > 0 ? 'FLAGGED' : 'ALLOWED',
        detail: `Scanned ${report.totalPackagesScanned} dependencies: ${report.vulnerableCount} known advisory matches.`,
      });
      res.json(report);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  // Phishing Analyzer & Analyst Training Scenarios
  app.get('/api/phishing/scenarios', requireAuth, (req, res) => {
    res.json({ trainingScenarios: PHISHING_TRAINING_SCENARIOS });
  });

  app.post('/api/phishing/analyze', requireAuth, (req, res) => {
    try {
      const report = analyzeEmailArtifact(req.body?.rawEmail);
      recordAuditEvent({
        userId: req.user.id,
        category: 'PHISHING_ANALYZER',
        action: 'EMAIL_ARTIFACT_INSPECTED',
        target: report.metadata.fromDomain,
        outcome: report.riskScore >= 60 ? 'FLAGGED' : 'ALLOWED',
        detail: `Verdict: ${report.verdict} (score ${report.riskScore}/100, ${report.indicators.length} indicators).`,
      });
      res.json(report);
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  // Self-defense probe
  app.post('/api/defense/probe', requireAuth, (req, res) => {
    const { payload } = req.body || {};
    const result = evaluateDefensiveProbe(payload);
    if (result.blocked) {
      // Also attribute event to logged-in user
      recordAuditEvent({
        userId: req.user.id,
        category: 'DEFENSE',
        action: 'MALICIOUS_PAYLOAD_BLOCKED',
        target: '/api/defense/probe',
        outcome: 'BLOCKED',
        detail: `Input filter intercepted: ${result.matchedRules.join(', ')}`,
      });
      res.status(400).json({
        blocked: true,
        matchedRules: result.matchedRules,
        message: 'Input blocked by CyberWatch defensive filter.',
      });
      return;
    }
    recordAuditEvent({
      userId: req.user.id,
      category: 'DEFENSE',
      action: 'DEFENSE_PROBE_CLEAN',
      target: '/api/defense/probe',
      outcome: 'ALLOWED',
      detail: 'Probe payload passed input validation cleanly.',
    });
    res.json({
      blocked: false,
      sanitizedOutput: result.sanitizedOutput,
      message: 'Input validated cleanly.',
    });
  });

  // Capstone documentation viewer
  app.get('/api/docs/:docName', requireAuth, (req, res) => {
    const allowedDocs = {
      architecture: 'SECURITY_ARCHITECTURE.md',
      testing: 'TESTING_REPORT.md',
      demo: 'DEMO_SCRIPT.md',
    };
    const fileName = allowedDocs[req.params.docName];
    if (!fileName) {
      res.status(404).json({ error: 'Document not found.' });
      return;
    }
    const fullPath = path.join(DOCS_DIR, fileName);
    if (!fs.existsSync(fullPath)) {
      res.status(404).json({ error: 'Document file not found.' });
      return;
    }
    res.json({
      title: fileName,
      content: fs.readFileSync(fullPath, 'utf8'),
    });
  });

  // Serve built frontend in production
  if (fs.existsSync(DIST_DIR)) {
    app.use(express.static(DIST_DIR));
    app.get('*', (req, res, next) => {
      if (req.path.startsWith('/api')) return next();
      res.sendFile(path.join(DIST_DIR, 'index.html'));
    });
  }

  return app;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const PORT = Number(process.env.PORT) || 4100;
  const HOST = process.env.HOST || (process.env.PORT ? '0.0.0.0' : '127.0.0.1');
  const app = createApp();
  app.listen(PORT, HOST, () => {
    console.log(`CyberWatch Cybersecurity Workbench listening on http://${HOST}:${PORT}`);
  });
}
