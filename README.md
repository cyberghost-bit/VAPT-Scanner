# Advanced VAPT Scanner

A hardened, defensive Vulnerability Assessment and Penetration Testing (VAPT) web application built with **Node.js**, **Express**, **EJS**, and **Vanilla JavaScript**.

> **Legal Notice:** Intended strictly for **authorized** security testing and educational assessment on systems you own or have explicit written permission to test.

---

## Quick Start

### Prerequisites
- Node.js **22+**
- npm

### Installation & Run

```bash
# 1. Install dependencies
npm install

# 2. Configure optional environment variables (see .env.example)
cp .env.example .env

# 3. Start the server (http://localhost:3000)
npm start
```

For development:
```bash
npm run dev
```

### Setting Up the First Account
No hardcoded credentials are shipped in the source code or displayed on the login page. You can either:
1. Open the app and click **Create Account** to register. The **first registered user** automatically receives the `admin` role and access to the bundled sample assessment report.
2. Or configure `ADMIN_USERNAME`, `ADMIN_EMAIL`, and `ADMIN_PASSWORD` in your environment variables before starting the server.

Password policy requires at least **10 characters** including an uppercase letter, lowercase letter, number, and symbol.

---

## Environment Variables

See `.env.example`:

| Variable | Description | Default |
|---|---|---|
| `PORT` | Server listening port | `3000` |
| `SESSION_SECRET` | Random secret for signing session cookies | Auto-generated in memory |
| `ADMIN_USERNAME` | Optional pre-seeded admin username | Unset |
| `ADMIN_EMAIL` | Optional pre-seeded admin email | `admin@vapt.local` |
| `ADMIN_PASSWORD` | Optional pre-seeded admin password | Unset |
| `ALLOW_PRIVATE_TARGETS` | Set `true` only on isolated labs to allow scanning local/RFC1918 targets | `false` |

---

## Assessment Capabilities

### Phase 1 — Reconnaissance
- Web technology, CMS, framework, and header fingerprinting
- Same-host web crawling for links, forms, and query parameters
- DNS-based subdomain lookup (filtering out private/reserved IPs)
- Common path and sensitive-file discovery with directory listing checks

### Phase 2 — Enumeration
- Common TCP port status checks
- Lightweight service banner inspection
- Operating system hinting from HTTP headers

### Phase 3 — Defensive Security Audits
- **Baseline-compared output reflection check** (reduces false positives caused by existing page markup)
- **DOM sink/source review** for client-side script hygiene
- **Verbose database error exposure check**
- **File/path & object-reference parameter hygiene review**
- **Anti-CSRF token checks** on discovered `POST` forms
- **Open redirect validation check**
- **Deep HTTP security header grading** (CSP directive inspection, HSTS `max-age`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`)
- **Per-cookie security flag audit** (`HttpOnly`, `Secure`, `SameSite`)
- **CORS misconfiguration & HTTP `TRACE` method checks**
- **TLS/SSL certificate validity, protocol version, and days-remaining expiry audit**
- **API endpoint discovery**
- **Dynamic OWASP Top 10 (2025) mapping** derived from actual scan results

### Phase 4 — Analysis & Reporting
- Deduplicated findings sorted by severity and CVSS score
- Weighted overall risk score (`Critical`, `High`, `Medium`, `Low`)
- Prioritized remediation checklist
- Downloadable **PDF** report (formatted via `pdfkit` with cover page, severity summary cards, findings, OWASP matrix, and page footers) and **JSON** report

---

## Built-In Security Safeguards

- **Authentication & Sessions**: `bcryptjs` (cost factor 12), constant-time checks on unknown usernames, session ID regeneration on login, 2-hour rolling idle timeout, `HttpOnly` cookies (with `Secure`, `SameSite=None`, and `Partitioned` on HTTPS), and automatic account lockout after 5 failed attempts.
- **CSRF & Origin Protection**: Per-session synchronizer CSRF tokens on all forms and AJAX mutations plus strict `Origin` vs `Host` verification.
- **Rate Limiting & Resource Caps**: Sliding-window rate limiters on auth and scan endpoints, 2 concurrent scans per user cap, and 64 KB request body limits.
- **HTTP Security Headers**: Strict CSP, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Strict-Transport-Security` (on HTTPS), and hidden `X-Powered-By`.
- **Target Validation**: Blocks non-HTTP(S) schemes, loopback (`localhost`, `127.0.0.1`, `::1`), cloud metadata (`169.254.169.254`), and private RFC1918 ranges by default (including DNS resolution checks).
- **Authorization & File Safety**: Resource ownership checks on every scan status, result, delete, and report download endpoint, plus canonical path-boundary checks on report files.

---

## Project Structure

```
├── server.js               # Express server, security middleware & routes
├── lib/
│   ├── database.js         # In-memory user/scan store & lockout tracker
│   ├── scanner.js          # Defensive assessment & target validation engine
│   └── reportGenerator.js  # PDF (pdfkit) & JSON report generator
├── views/
│   ├── partials/           # Shared EJS header & footer
│   ├── login.ejs
│   ├── register.ejs
│   ├── forgot_password.ejs
│   ├── dashboard.ejs
│   ├── scan.ejs
│   ├── results.ejs
│   ├── history.ejs
│   └── help.ejs
├── static/
│   ├── css/                # Application styles
│   ├── js/                 # Vanilla JS interactions (CSRF-aware)
│   └── reports/            # Generated PDF & JSON reports
├── .env.example
└── package.json
```

---

## Persistence Note

By default, users and scan history are stored in memory and reset when the server restarts. For persistent multi-user storage across restarts, connect a hosted database (e.g., PostgreSQL / Cloud SQL or Firestore) and configure `SESSION_SECRET` in your environment.

---

## License

Provided for authorized security testing and educational use.
