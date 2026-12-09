export const SAMPLE_NGINX_ATTACK_LOG = `192.168.1.24 - - [09/Dec/2026:08:12:04 +0000] "GET / HTTP/1.1" 200 4120 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
192.168.1.24 - - [09/Dec/2026:08:12:09 +0000] "GET /assets/app.css HTTP/1.1" 200 1890 "http://127.0.0.1/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
10.14.22.88 - - [09/Dec/2026:08:14:11 +0000] "GET /.env HTTP/1.1" 404 196 "-" "Mozilla/5.0"
10.14.22.88 - - [09/Dec/2026:08:14:12 +0000] "GET /.git/config HTTP/1.1" 404 196 "-" "Gobuster/3.6"
10.14.22.88 - - [09/Dec/2026:08:14:13 +0000] "GET /wp-login.php HTTP/1.1" 404 196 "-" "Nikto/2.5.0"
10.14.22.88 - - [09/Dec/2026:08:15:01 +0000] "GET /api/users?id=1'%20OR%201=1-- HTTP/1.1" 403 128 "-" "sqlmap/1.8.2"
10.14.22.88 - - [09/Dec/2026:08:15:04 +0000] "GET /api/users?id=1%20UNION%20SELECT%20username,password%20FROM%20users HTTP/1.1" 403 128 "-" "sqlmap/1.8.2"
172.16.4.19 - - [09/Dec/2026:09:02:18 +0000] "GET /search?q=<script>alert(document.cookie)</script> HTTP/1.1" 400 220 "-" "Mozilla/5.0"
172.16.4.19 - - [09/Dec/2026:09:03:05 +0000] "GET /download?file=../../../../etc/passwd HTTP/1.1" 403 142 "-" "curl/8.4.0"
172.16.4.19 - - [09/Dec/2026:09:04:41 +0000] "POST /api/tools/ping?host=127.0.0.1;cat%20/etc/shadow HTTP/1.1" 403 142 "-" "curl/8.4.0"
198.51.100.42 - - [09/Dec/2026:10:11:02 +0000] "POST /api/login HTTP/1.1" 401 94 "-" "python-requests/2.31.0"
198.51.100.42 - - [09/Dec/2026:10:11:03 +0000] "POST /api/login HTTP/1.1" 401 94 "-" "python-requests/2.31.0"
198.51.100.42 - - [09/Dec/2026:10:11:04 +0000] "POST /api/login HTTP/1.1" 401 94 "-" "python-requests/2.31.0"
198.51.100.42 - - [09/Dec/2026:10:11:05 +0000] "POST /api/login HTTP/1.1" 401 94 "-" "python-requests/2.31.0"
198.51.100.42 - - [09/Dec/2026:10:11:06 +0000] "POST /api/login HTTP/1.1" 401 94 "-" "python-requests/2.31.0"
198.51.100.42 - - [09/Dec/2026:10:11:07 +0000] "POST /api/login HTTP/1.1" 401 94 "-" "python-requests/2.31.0"
192.168.1.45 - - [09/Dec/2026:11:20:10 +0000] "GET /api/health HTTP/1.1" 200 65 "-" "Mozilla/5.0"`;

export const SAMPLE_SSH_AUTH_LOG = `Dec 09 03:14:01 bastion-01 sshd[4412]: Invalid user admin from 203.0.113.77 port 51922
Dec 09 03:14:03 bastion-01 sshd[4412]: Failed password for invalid user admin from 203.0.113.77 port 51922 ssh2
Dec 09 03:14:05 bastion-01 sshd[4415]: Failed password for root from 203.0.113.77 port 51940 ssh2
Dec 09 03:14:08 bastion-01 sshd[4418]: Failed password for root from 203.0.113.77 port 51955 ssh2
Dec 09 03:14:11 bastion-01 sshd[4420]: Failed password for deploy from 203.0.113.77 port 51988 ssh2
Dec 09 03:14:14 bastion-01 sshd[4424]: Failed password for postgres from 203.0.113.77 port 52004 ssh2
Dec 09 03:18:40 bastion-01 sshd[4501]: Accepted publickey for ops-eng from 10.0.1.15 port 49112 ssh2
Dec 09 03:22:19 bastion-01 sudo[4530]: intern-test : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/intern-test ; USER=root ; COMMAND=/bin/bash`;

export const SAMPLE_PACKAGE_MANIFEST = JSON.stringify(
  {
    name: 'legacy-portal-lab',
    version: '1.4.0',
    dependencies: {
      express: '4.17.1',
      lodash: '4.17.19',
      jsonwebtoken: '8.5.1',
      axios: '0.27.2',
      minimist: '1.2.5',
      qs: '6.9.6',
      react: '19.0.0',
    },
  },
  null,
  2
);

export const SAMPLE_PHISHING_EMAILS = [
  {
    id: 'phish-1',
    label: 'Spoofed Microsoft MFA Reset',
    raw: `From: "Microsoft Security Team" <alerts@micros0ft-verify-auth.xyz>
Reply-To: support-desk@credential-reset-portal.top
Return-Path: <bounce@mailer.micros0ft-verify-auth.xyz>
Subject: Urgent: Unusual sign-in detected - Verify your account within 24 hours
Authentication-Results: mx.internal.lab; spf=fail (sender IP 185.220.101.44); dkim=fail; dmarc=fail
Received: from mail.micros0ft-verify-auth.xyz (185.220.101.44) by mx.internal.lab; Tue, 09 Dec 2026 09:41:12 +0000

Your corporate session will be suspended within 24 hours due to an unverified login attempt.
Please confirm your identity and reset your MFA token immediately:
https://xn--mcrosoft-s0a.com/auth/login
Backup verification link: http://185.220.101.44/sso-verify`,
  },
  {
    id: 'phish-2',
    label: 'Payroll / HR Redirect Trap',
    raw: `From: "HR Payroll Operations" <hr-notices@company-benefits-portal.com>
Reply-To: payroll-audit@gmail.com
Return-Path: <noreply@bulkmailer-19.click>
Subject: Immediate action required: Updated Q4 Direct Deposit Form
Authentication-Results: mx.internal.lab; spf=softfail; dkim=none; dmarc=fail
Received: from relay19.bulkmailer-19.click (198.51.100.91) by mx.internal.lab

All staff must confirm their bank routing details before Friday 5:00 PM.
Open the secure portal below to update your payroll profile:
https://company.com@tinyurl.com/payroll-update-2026`,
  },
  {
    id: 'legit-1',
    label: 'Legitimate Internal Build Notification',
    raw: `From: "CI Build Bot" <ci@acme-security.internal>
Reply-To: ci@acme-security.internal
Return-Path: <ci@acme-security.internal>
Subject: [CI] Nightly security scan passed for cyberwatch-main
Authentication-Results: mx.acme-security.internal; spf=pass; dkim=pass; dmarc=pass
Received: from runner-04.acme-security.internal (10.20.4.18) by mx.acme-security.internal

Build #482 completed with 0 critical dependency findings.
View artifact details on the internal registry:
https://ci.acme-security.internal/builds/482`,
  },
];

export const PHISHING_TRAINING_SCENARIOS = [
  {
    id: 'sim-1',
    title: 'Executive Wire / Reply-To Hijack',
    from: '"CFO Office - Priya Nair" <priya.nair@acme-corp.com>',
    replyTo: 'priya.nair.urgent@protonmail-relay.xyz',
    auth: 'SPF: softfail | DKIM: none | DMARC: fail',
    subject: 'Confidential vendor settlement needed before 3 PM',
    body: 'I am in a board meeting and cannot take calls. Please process the attached vendor invoice ($18,400) immediately and reply directly to this email with the confirmation receipt.',
    link: 'https://acme-corp.com@198.51.100.55/invoice-pdf',
    isPhishing: true,
    correctIndicators: ['Reply-To domain mismatch', 'DMARC/SPF failure', '@ authority URL obfuscation', 'Artificial urgency'],
    explanation:
      'Even though the From display looks plausible, DMARC failed, Reply-To diverts responses to an external .xyz domain, and the URL uses an "@" credential prefix to mask an IP address.',
  },
  {
    id: 'sim-2',
    title: 'GitHub Security Advisory Digest',
    from: '"GitHub" <noreply@github.com>',
    replyTo: 'noreply@github.com',
    auth: 'SPF: pass | DKIM: pass | DMARC: pass',
    subject: '[GitHub] Dependabot alert: 1 moderate severity vulnerability in acme/web-portal',
    body: 'Dependabot found a moderate-severity advisory in your repository dependencies. Review the pull request or advisory directly in your GitHub security tab.',
    link: 'https://github.com/acme/web-portal/security/dependabot',
    isPhishing: false,
    correctIndicators: ['SPF/DKIM/DMARC all pass', 'Exact domain match', 'Official destination URL'],
    explanation:
      'All three email authentication mechanisms pass and align with github.com, and the destination URL points cleanly to github.com without urgency tricks or credential prompts.',
  },
  {
    id: 'sim-3',
    title: 'IDN Homograph SSO Expiry Alert',
    from: '"IT Service Desk" <helpdesk@acme-support.top>',
    replyTo: 'helpdesk@acme-support.top',
    auth: 'SPF: pass | DKIM: pass | DMARC: none',
    subject: 'Password expires in 2 hours — keep current credentials',
    body: 'Your corporate SSO password expires today. Click below to keep your existing password and avoid losing VPN access.',
    link: 'https://xn--acme-sso-9wa.com/login',
    isPhishing: true,
    correctIndicators: ['Suspicious .top sender TLD', 'Punycode (xn--) homograph link', 'Password expiration urgency'],
    explanation:
      'Notice that SPF/DKIM can PASS for an attacker-owned lookalike domain (.top)! Always inspect the actual domain, punycode (xn--) URLs, and credential-urgency lures.',
  },
];

