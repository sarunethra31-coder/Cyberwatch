# Security Architecture — CyberWatch Cybersecurity Workbench

## 1. System Purpose & Multi-User Isolation

CyberWatch is a multi-user defensive and security-assessment workbench designed so developers and analysts can connect and audit their own software applications:

1. **Persistent Account Authentication**: Passwords are salted and hashed with Node `crypto.scryptSync` and verified via `crypto.timingSafeEqual`. Sessions issue a 256-bit random token stored as a SHA-256 hash in `data/workbench-state.json` and delivered via an `HttpOnly`, `SameSite=Lax` cookie renewed on session verification (`expiresAt: null`), persisting across browser restarts until explicit logout (`POST /api/auth/logout`).
2. **Per-User Workspace Isolation**: Registered software projects, ingested log buffers, authorized scope entries, saved log analyses, vulnerabilities, and audit events are strictly partitioned by `userId`.
3. **Software Log Ingestion API**: Each registered software project receives a dedicated `sd_live_...` API key to stream logs via `POST /api/ingest/logs` (`x-api-key` or `Authorization: Bearer`).
4. **Authorized Target & Header Audit**: HTTP security header posture scoring, TLS certificate inspection, DNS SPF/DMARC verification, and scoped port probing.
5. **Vulnerability & CVSS Workbench**: Deterministic FIRST.org CVSS v3.1 calculator, dependency manifest CVE matcher, and finding register.
6. **Phishing Analyzer & Triage Lab**: RFC-5322 email header alignment analyzer and URL homograph detector.

---

## 2. Authorized Scope Enforcement (Objective #3)

All active network operations (`POST /api/audit/inspect`) pass through `server/lib/scopeGuard.js`:

- **Unconditional SSRF / Metadata Denylist**: `169.254.169.254`, `169.254.0.0/16`, `metadata.google.internal`, and `100.100.100.200` are always rejected.
- **Permitted Local/Lab Ranges**: Loopback (`127.0.0.1`, `localhost`, `::1`) and RFC1918 private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).
- **Explicit Attestation Allowlist**: Any other hostname requires prior registration by the signed-in user with `attested: true`.
- **Audit Logging**: Every allowed inspection and every `HTTP 403` scope block is recorded in the user's `auditEvents` trail.

---

## 3. Threat Model (STRIDE Summary)

| Threat | Vector | Control Implemented |
| :--- | :--- | :--- |
| **Spoofing / Session Hijack** | XSS reading session token or weak password storage | `HttpOnly` + `SameSite=Lax` cookies; `scrypt` per-user salted hashes; SHA-256 hashed session tokens |
| **Tampering / XSS** | Untrusted log or `.eml` strings rendered in UI | React auto-escaping, strict `Content-Security-Policy` (`object-src 'none'`), and defensive probe sanitizer |
| **Repudiation** | Unrecorded logins, key rotations, or scope changes | Append-only per-user `auditEvents` log exportable as JSON |
| **Information Disclosure** | Cross-tenant leakage or server banners | Strict `userId` filtering on all authenticated routes; `app.disable('x-powered-by')`; `Cache-Control: no-store` |
| **Denial of Service** | API flooding or slow target hangs | Sliding-window rate limiter (`200 req/min`), 2MB JSON cap, 5s `AbortController` timeout, 450ms socket timeout |
| **Elevation / SSRF** | Probing cloud metadata or unauthorized public targets | `evaluateScopeAuthorization()` enforcing metadata block + per-user allowlist check |
