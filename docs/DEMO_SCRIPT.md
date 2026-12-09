# Demo Video Walkthrough Script (3–4 Minutes)

Use this checklist when recording your capstone demonstration video:

1. **Introduction & Architecture (0:00 – 0:40)**
   - Show the **Overview** screen (`http://127.0.0.1:4100` or Vite dev server).
   - Highlight the **Authorized Scope Only** policy banner and live runtime posture (`CSP`, rate limiting, `X-Powered-By` stripped).
   - Run the **Live Defense Control Verification** widget using `SQLi Sample` and `Benign Input`, then show the resulting `BLOCKED` / `ALLOWED` entries in the audit log table.

2. **Log Analyzer (0:40 – 1:30)**
   - Open **Log Analyzer**, click **Load Nginx Sample**, and click **Run Threat Detection**.
   - Point out the parsed counts, brute-force IP correlation alert, hourly flagged bar chart, MITRE ATT&CK rule mapping, and IP/severity filters.
   - Switch to **Load SSH auth.log Sample**, re-run, and click **Export Incident Report (.md)**.

3. **Target & Header Audit + Scope Guard (1:30 – 2:20)**
   - Open **Target & Header Audit** and inspect `http://127.0.0.1:4100/api/health`.
   - Show the HTTP security header matrix (`PASS` on CSP, HSTS note on local HTTP, `nosniff`, `X-Frame-Options`) and scoped port table.
   - Click **Test Scope Block** (`https://unapproved-external-site.example.com`) and run audit to demonstrate the `HTTP 403 SCOPE GUARD BLOCKED` enforcement.

4. **Vulnerability & CVSS + Phishing Analyzer (2:20 – 3:20)**
   - Open **Vulnerability & CVSS**: adjust CVSS v3.1 metrics, show live vector/score update, log a sample finding, and run **Dependency CVE Scanner** on the sample `package.json`.
   - Open **Phishing Analyzer**: inspect the *Spoofed Microsoft MFA Reset* sample (`SPF/DKIM/DMARC fail`, `xn--` punycode URL, raw IP link), then answer one scenario in the **Defensive Triage Simulator**.

5. **Scope & Audit Trail + Docs (3:20 – 3:45)**
   - Open **Scope & Audit Trail** to show the recorded `UNAUTHORIZED_TARGET_BLOCKED` and `MALICIOUS_PAYLOAD_BLOCKED` entries, then open **Architecture & Docs** and verify `npm test` passing in the terminal.

