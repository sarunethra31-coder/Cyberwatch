# CyberWatch — Cybersecurity Operations & Assessment Workbench

CyberWatch is a multi-user cybersecurity operations and assessment workbench built for monitoring, auditing, and securing your own software applications. Each user registers an isolated workspace, remains signed in across browser restarts until explicit logout, connects their own software via API key or file upload, and performs authorized security audits.

## Key Capabilities

- **Multi-User Auth & Persistent Sessions (`server/lib/auth.js`)**: Password hashing via `scrypt` + per-user random salt and `timingSafeEqual` verification. Issues a persistent `HttpOnly`, `SameSite=Lax` session cookie backed by disk storage with no server-side expiration so closing the tab or browser keeps you logged in until you click **Log Out**.
- **My Software & Live Log Ingestion (`POST /api/ingest/logs`)**: Register your own applications, generate dedicated `sd_live_...` API keys, and stream real logs from Node.js, Python, Nginx, or cURL straight into your workspace buffer.
- **Log Analyzer (`server/lib/logAnalyzer.js`)**: Analyzes live ingested log buffers, uploaded `.log`/`.json` files, or pasted logs for SQLi, XSS, path traversal, command injection, scanners, and brute-force bursts mapped to MITRE ATT&CK IDs; exports Markdown incident reports.
- **Authorized Target & Header Audit (`server/lib/targetInspector.js`)**: Evaluates HTTP security headers (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), TLS certificates, DNS `A`/`MX`/SPF/DMARC records, and scoped service ports.
- **Scope Guard Enforcement (`server/lib/scopeGuard.js`)**: Restricts active probing strictly to loopback (`127.0.0.1`/`localhost`), RFC1918 private labs, or explicitly attested hosts in your workspace allowlist while unconditionally blocking cloud metadata ranges (`169.254.0.0/16`).
- **Vulnerability & CVSS Workbench (`server/lib/cvss.js`, `server/lib/vulnScanner.js`)**: Deterministic FIRST.org CVSS v3.1 calculator, `package.json` / lockfile dependency CVE matcher, and finding lifecycle register.
- **Phishing Analyzer & Triage Lab (`server/lib/phishingAnalyzer.js`)**: Inspects `.eml` / raw SMTP headers (`From`, `Reply-To`, `Return-Path`, SPF/DKIM/DMARC), punycode (`xn--`) and `@`-obfuscated URLs, suspicious TLDs, and includes an analyst triage simulator.

## Quick Start

```bash
# 1. Install dependencies
npm install

# 2. Run automated unit & integration tests
npm test

# 3. Build frontend and start unified server on http://127.0.0.1:4100
npm run build
npm start
```

## Capstone Deliverables Included

- Security Architecture & STRIDE Threat Model: [`docs/SECURITY_ARCHITECTURE.md`](docs/SECURITY_ARCHITECTURE.md)
- Automated & Manual Testing Report: [`docs/TESTING_REPORT.md`](docs/TESTING_REPORT.md)
- Demo Video Walkthrough Script: [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md)
- Automated Test Suite: [`tests/security-workbench.test.js`](tests/security-workbench.test.js)
