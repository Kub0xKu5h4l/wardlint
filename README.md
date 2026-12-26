# WardLint

WardLint is a **passive web security auditor** designed as a pre-launch security gate. It provides one command, plain-English findings, and a re-scan that proves fixes worked.

## Installation

```bash
python -m venv .venv
# On Windows: .venv\Scripts\activate
# On Unix: source .venv/bin/activate
pip install -e ".[web,dev]"
```

## Usage

### CLI Scanner
```bash
wardlint scan https://example.com --format sarif --output results.sarif --fail-under 80
```
- Formats: `text`, `json`, `sarif` (SARIF 2.1.0 output for CI/CD and GitHub code scanning).
- Exit codes:
  - `0`: Scan completed and score met `--fail-under` threshold.
  - `1`: Scan completed but score was below `--fail-under`.
  - `2`: Invalid target URL or scan error.

### Web UI
```bash
wardlint web --host 127.0.0.1 --port 5000
```
- Results pages feature download buttons for PDF reports, JSON exports, and SARIF 2.1.0 reports.

### CI/CD & Docker
- **GitHub Action (`action.yml`) & Workflow**: Automated scanning with SARIF build artifact upload and tolerant code scanning integration.
- **Docker**: Secure non-root container image support (`docker build -t wardlint .`).

## What It Checks Today
- **Security Headers & Values**: Presence and strength validation for CSP, HSTS (max-age, includeSubDomains), X-Frame-Options, X-Content-Type-Options (`nosniff`), and Referrer-Policy.
- **HTML & SRI Audit**: Subresource Integrity (SRI) on external scripts/stylesheets, mixed content detection on HTTPS pages, `target=_blank` link safety (`rel="noopener"`), and insecure form action/password checks.
- **DNS Trust & Security.txt**: SPF, DMARC, and CAA DNS record checks across domain hierarchies, plus `/.well-known/security.txt` validation.
- **TLS/SSL Certificate**: HTTPS encryption status, issuer, expiry date, validity.
- **Cookies**: Secure, HttpOnly, and SameSite flag analysis.
- **Redirects**: HTTP-to-HTTPS upgrade checks and redirect chains.
- **Scoring & Reporting**: 0-100 security score, risk level classification, and PDF report generation via web UI (with multi-page remediation guidance sections).
- **Remediation & Mapping**: OWASP Top 10:2025 and CWE mapping for findings, plus actionable fix snippets (Nginx, Apache, Flask, Express) and guidance (TLS, HTML, DNS), displayed across CLI, Web UI results pages, and PDF reports.
- **CLI & Output**: CLI text output displays references and indented fix snippets for failing findings only. JSON and SARIF (2.1.0) output formats supported. Scoring rules can be customized programmatically via `calculate_score(findings, deductions=...)`.

## Safety
- **Passive by default**: Performs GET/HEAD requests, TLS handshakes, and DNS lookups only. No exploitation, brute-forcing, or payload injection.
- Public mode blocks private, loopback, and link-local IP addresses.

## Roadmap & Planned Features
- **Phase 2**: Safety hardening (completed).
- **Phase 3**: Extended security checks (completed).
- **Phase 4**: Remediation, OWASP/CWE mapping, and overridable scoring rules (completed).
- **Phase 5**: JSON/SARIF output, GitHub Action integration, and containerization.

## Origin
WardLint evolved from **SecureScan**, a monolithic Flask application (preserved on tag `v1-original`). Refactored into a modular library with clean src-layout packaging, reusable core engine, CLI, and web UI.

## Development & Testing
```bash
python -m pytest
ruff check .
```

## License
MIT (LICENSE file added at release)
