# Testing & Security Verification Report — CyberWatch

**Environment:** Windows, Node.js v25.5.0, npm 11.8.0  
**Test Runner:** `node --test tests/*.test.js`  
**Build Tool:** Vite v6.4.6 (`npm run build`)

---

## 1. Automated Unit & Integration Test Results

Executed via `npm test`: **8 / 8 tests passed (0 failed, 0 skipped, 1386.96ms total)**.

| # | Test Case | Scope | Result |
| :--- | :--- | :--- | :--- |
| 1 | `ScopeGuard allows loopback and RFC1918 private lab addresses` | `server/lib/scopeGuard.js` | PASS |
| 2 | `ScopeGuard blocks unapproved external hosts and cloud metadata SSRF targets` | `server/lib/scopeGuard.js` | PASS |
| 3 | `ScopeGuard permits explicitly attested allowlist host` | `server/lib/scopeGuard.js` | PASS |
| 4 | `CVSS v3.1 calculator matches FIRST.org reference vectors` | `server/lib/cvss.js` | PASS |
| 5 | `LogAnalyzer detects SQLi, XSS, traversal, scanners, and brute-force bursts` | `server/lib/logAnalyzer.js` | PASS |
| 6 | `VulnScanner flags outdated vulnerable npm dependencies` | `server/lib/vulnScanner.js` | PASS |
| 7 | `PhishingAnalyzer distinguishes spoofed phishing vs legitimate email` | `server/lib/phishingAnalyzer.js` | PASS |
| 8 | `Multi-user persistent auth, software log ingestion, user isolation, and scope guard` | `server/index.js` + `server/lib/auth.js` | PASS |

---

## 2. Production Build Verification

Executed via `npm run build` (`vite build`):
- Transformed 1,601 modules without errors.
- Output artifacts generated in `dist/`:
  - `dist/index.html` (0.77 kB)
  - `dist/assets/index-BCLg7WXa.css` (9.88 kB)
  - `dist/assets/index-7wlFkkj3.js` (294.74 kB)

---

## 3. Authentication, Isolation & Security Control Verification

| Control | Verification Method | Observed Result |
| :--- | :--- | :--- |
| **Unauthenticated Blocking** | `GET /api/overview` without session cookie | Rejected with `HTTP 401` |
| **Persistent Session Cookie** | `POST /api/auth/register` & `POST /api/auth/login` | Issues `HttpOnly`, `SameSite=Lax` persistent cookie (`expiresAt: null` on server) backed by `data/workbench-state.json` |
| **Explicit Logout Revocation** | `POST /api/auth/logout` followed by `GET /api/overview` | Session deleted on disk; subsequent request with old cookie returns `HTTP 401` |
| **Multi-User Isolation** | User B calls `GET /api/projects` after User A creates a project | User B observes `0` projects |
| **Live Software Log Ingestion** | `POST /api/ingest/logs` with `x-api-key` | Accepted (`HTTP 202`) and flagged threat count returned |
| **Out-of-Scope Blocking** | `POST /api/audit/inspect` with unapproved external host | Rejected with `HTTP 403` |
| **Defensive Input Filter** | `POST /api/defense/probe` with `' OR 1=1 --` | Rejected with `HTTP 400`, `blocked: true` |

---

## 4. Reproducibility Commands

```bash
npm install
npm test
npm run build
npm start
```
