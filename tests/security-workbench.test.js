import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { evaluateScopeAuthorization } from '../server/lib/scopeGuard.js';
import { calculateCVSS31 } from '../server/lib/cvss.js';
import { analyzeLogs } from '../server/lib/logAnalyzer.js';
import { scanPackageManifest } from '../server/lib/vulnScanner.js';
import { analyzeEmailArtifact } from '../server/lib/phishingAnalyzer.js';
import {
  SAMPLE_NGINX_ATTACK_LOG,
  SAMPLE_SSH_AUTH_LOG,
  SAMPLE_PACKAGE_MANIFEST,
  SAMPLE_PHISHING_EMAILS,
} from '../server/samples/samples.js';
import { createApp } from '../server/index.js';
import vercelHandler from '../api/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STATE_FILE = path.resolve(__dirname, '../data/workbench-state.json');

function extractCookieValue(setCookieHeader) {
  assert.ok(setCookieHeader, 'Expected Set-Cookie header');
  const firstPart = setCookieHeader.split(';')[0];
  return firstPart;
}

test('ScopeGuard allows loopback and RFC1918 private lab addresses', () => {
  const local = evaluateScopeAuthorization('http://127.0.0.1:4100/api/health', []);
  assert.equal(local.allowed, true);
  assert.equal(local.mode, 'LOOPBACK_OWNED');

  const lan = evaluateScopeAuthorization('http://192.168.1.50:8080', []);
  assert.equal(lan.allowed, true);
  assert.equal(lan.mode, 'RFC1918_PRIVATE_LAB');
});

test('ScopeGuard blocks unapproved external hosts and cloud metadata SSRF targets', () => {
  const external = evaluateScopeAuthorization('https://example.com', []);
  assert.equal(external.allowed, false);

  const metadata = evaluateScopeAuthorization('http://169.254.169.254/latest/meta-data/', [
    { host: '169.254.169.254', attested: true },
  ]);
  assert.equal(metadata.allowed, false);
});

test('ScopeGuard permits explicitly attested allowlist host', () => {
  const res = evaluateScopeAuthorization('https://staging.owned-lab.example', [
    { host: 'staging.owned-lab.example', attested: true },
  ]);
  assert.equal(res.allowed, true);
  assert.equal(res.mode, 'ALLOWLIST_ATTESTED');
});

test('CVSS v3.1 calculator matches FIRST.org reference vectors', () => {
  const crit = calculateCVSS31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
  assert.equal(crit.score, 9.8);
  assert.equal(crit.severity, 'Critical');

  const med = calculateCVSS31('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N');
  assert.equal(med.score, 6.1);
  assert.equal(med.severity, 'Medium');
});

test('LogAnalyzer detects SQLi, XSS, traversal, scanners, and brute-force bursts', () => {
  const nginxRes = analyzeLogs(SAMPLE_NGINX_ATTACK_LOG);
  assert.ok(nginxRes.summary.flaggedEvents >= 7);
  assert.equal(nginxRes.summary.bruteForceIps, 1);
  assert.equal(nginxRes.bruteForceAlerts[0].ip, '198.51.100.42');

  const sshRes = analyzeLogs(SAMPLE_SSH_AUTH_LOG);
  assert.equal(sshRes.summary.bruteForceIps, 1);
  assert.equal(sshRes.bruteForceAlerts[0].ip, '203.0.113.77');
});

test('VulnScanner flags outdated vulnerable npm dependencies', () => {
  const report = scanPackageManifest(SAMPLE_PACKAGE_MANIFEST);
  assert.equal(report.totalPackagesScanned, 7);
  assert.ok(report.vulnerableCount >= 5);
  assert.ok(report.findings.some((f) => f.package === 'minimist' && f.cve === 'CVE-2021-44906'));
});

test('PhishingAnalyzer distinguishes spoofed phishing vs legitimate email', () => {
  const phish = analyzeEmailArtifact(SAMPLE_PHISHING_EMAILS[0].raw);
  assert.equal(phish.verdict, 'High-Risk Phishing');
  assert.ok(phish.riskScore >= 60);

  const legit = analyzeEmailArtifact(SAMPLE_PHISHING_EMAILS[2].raw);
  assert.equal(legit.verdict, 'Likely Legitimate');
  assert.equal(legit.riskScore, 0);
});

test('Multi-user persistent auth, software log ingestion, user isolation, and scope guard', async () => {
  const backup = fs.existsSync(STATE_FILE) ? fs.readFileSync(STATE_FILE, 'utf8') : null;
  if (fs.existsSync(STATE_FILE)) fs.unlinkSync(STATE_FILE);

  const app = createApp();
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. Unauthenticated access blocked
    const unauth = await fetch(`${baseUrl}/api/overview`);
    assert.equal(unauth.status, 401);

    // 2. Register User A -> persistent HttpOnly cookie with no server expiration
    const regA = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Alice Dev',
        email: 'alice@example.com',
        password: 'StrongPassword123',
        organization: 'Alice Soft',
      }),
    });
    assert.equal(regA.status, 201);
    const setCookieA = regA.headers.get('set-cookie');
    assert.ok(setCookieA.includes('HttpOnly'));
    assert.ok(setCookieA.includes('Max-Age=34560000'));
    const regAJson = await regA.json();
    assert.equal(regAJson.session.expiresAt, null);
    const cookieA = extractCookieValue(setCookieA);

    // 3. Register User A's software & get API key
    const projRes = await fetch(`${baseUrl}/api/projects`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookieA },
      body: JSON.stringify({
        name: 'Billing API',
        stack: 'Node.js',
        baseUrl: `${baseUrl}/api/health`,
        environment: 'Production',
      }),
    });
    assert.equal(projRes.status, 201);
    const { project } = await projRes.json();
    assert.ok(project.apiKey.startsWith('sd_live_'));

    // 4. Push live log from external software via API key
    const ingestRes = await fetch(`${baseUrl}/api/ingest/logs`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': project.apiKey,
      },
      body: JSON.stringify({
        source: 'Billing API',
        lines: [
          '10.0.0.9 - - [09/Dec/2026:12:00:00 +0000] "GET /items?id=1%20UNION%20SELECT%201,2 HTTP/1.1" 403 120 "-" "sqlmap/1.8"',
        ],
      }),
    });
    assert.equal(ingestRes.status, 202);
    const ingestJson = await ingestRes.json();
    assert.equal(ingestJson.accepted, 1);
    assert.equal(ingestJson.flaggedEvents, 1);

    // 5. Register User B and verify isolation (User B sees 0 projects and 0 ingested logs)
    const regB = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Bob Ops',
        email: 'bob@example.com',
        password: 'AnotherPassword123',
      }),
    });
    assert.equal(regB.status, 201);
    const cookieB = extractCookieValue(regB.headers.get('set-cookie'));

    const bobProjects = await (
      await fetch(`${baseUrl}/api/projects`, { headers: { Cookie: cookieB } })
    ).json();
    assert.equal(bobProjects.projects.length, 0);

    // 6. Scope Guard blocks external unapproved target with 403
    const blockedAudit = await fetch(`${baseUrl}/api/audit/inspect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookieA },
      body: JSON.stringify({ target: 'https://unapproved-target.example.com' }),
    });
    assert.equal(blockedAudit.status, 403);

    // 7. Defensive probe blocks SQLi and automatically logs to user's live log stream
    const probeBlocked = await fetch(`${baseUrl}/api/defense/probe`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookieA },
      body: JSON.stringify({ payload: "' OR 1=1 --" }),
    });
    assert.equal(probeBlocked.status, 400);

    const aliceLogs = await (
      await fetch(`${baseUrl}/api/ingest/logs`, { headers: { Cookie: cookieA } })
    ).json();
    assert.ok(aliceLogs.logs.some((l) => l.projectId === 'workbench-telemetry'));

    const bobLogs = await (
      await fetch(`${baseUrl}/api/ingest/logs`, { headers: { Cookie: cookieB } })
    ).json();
    assert.equal(
      bobLogs.logs.some((l) => l.projectId === project.id || l.raw.includes('alice@example.com')),
      false
    );

    // 8. Logout revokes session so User A's cookie no longer works
    const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: { Cookie: cookieA },
    });
    assert.equal(logoutRes.status, 200);

    const afterLogout = await fetch(`${baseUrl}/api/overview`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(afterLogout.status, 401);

    // 9. Explicit re-login restores session
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@example.com', password: 'StrongPassword123' }),
    });
    assert.equal(loginRes.status, 200);
    const freshCookieA = extractCookieValue(loginRes.headers.get('set-cookie'));
    const aliceProjects = await (
      await fetch(`${baseUrl}/api/projects`, { headers: { Cookie: freshCookieA } })
    ).json();
    assert.equal(aliceProjects.projects.length, 1);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    if (backup !== null) {
      fs.writeFileSync(STATE_FILE, backup, 'utf8');
    } else if (fs.existsSync(STATE_FILE)) {
      fs.unlinkSync(STATE_FILE);
    }
  }
});

test('Vercel api/index.js handler reconstructs rewritten __path URLs cleanly', async () => {
  const server = http.createServer((req, res) => vercelHandler(req, res));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const res = await fetch(`${baseUrl}/api/index?__path=health`);
    assert.equal(res.status, 200);
    const json = await res.json();
    assert.equal(json.status, 'operational');

    const meRes = await fetch(`${baseUrl}/api/index?__path=auth/me`);
    assert.equal(meRes.status, 200);
    const meJson = await meRes.json();
    assert.equal(meJson.authenticated, false);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('Stateless signed session & projects cookies survive serverless cold-start state wipe', async () => {
  const backup = fs.existsSync(STATE_FILE) ? fs.readFileSync(STATE_FILE, 'utf8') : null;
  if (fs.existsSync(STATE_FILE)) fs.unlinkSync(STATE_FILE);

  const app = createApp();
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const reg = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Cloud User',
        email: 'cloud@example.com',
        password: 'CloudPassword123',
      }),
    });
    assert.equal(reg.status, 201);
    const sessionCookie = extractCookieValue(reg.headers.get('set-cookie'));

    const proj = await fetch(`${baseUrl}/api/projects`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: sessionCookie },
      body: JSON.stringify({
        name: 'StoreFront',
        stack: 'Node.js / Express',
        environment: 'Production',
      }),
    });
    assert.equal(proj.status, 201);
    const setCookies = proj.headers.getSetCookie ? proj.headers.getSetCookie() : [proj.headers.get('set-cookie')];
    const projectsCookie = extractCookieValue(setCookies.find((c) => c.startsWith('sd_projects=')));
    const combinedCookie = `${sessionCookie}; ${projectsCookie}`;

    // Simulate a brand-new cold Vercel container with empty /tmp state
    if (fs.existsSync(STATE_FILE)) fs.unlinkSync(STATE_FILE);

    const projectsAfterWipe = await fetch(`${baseUrl}/api/projects`, {
      headers: { Cookie: combinedCookie },
    });
    assert.equal(projectsAfterWipe.status, 200);
    const json = await projectsAfterWipe.json();
    assert.equal(json.projects.length, 1);
    assert.equal(json.projects[0].name, 'StoreFront');
  } finally {
    await new Promise((resolve) => server.close(resolve));
    if (backup !== null) {
      fs.writeFileSync(STATE_FILE, backup, 'utf8');
    } else if (fs.existsSync(STATE_FILE)) {
      fs.unlinkSync(STATE_FILE);
    }
  }
});
