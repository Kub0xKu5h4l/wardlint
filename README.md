# WardLint - Pre-Launch Security Auditor

[![GitHub Repository](https://img.shields.io/badge/GitHub-Kub0xKu5h4l%2Fwardlint-blue)](https://github.com/Kub0xKu5h4l/wardlint)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

WardLint is a **passive web security auditor** designed as a pre-launch security gate. It provides one command, plain-English findings, copy-paste fixes, and a re-scan that proves fixes worked.

## What It Does

- **One Command Audit**: Run `wardlint scan <url>` to analyze any web application.
- **Actionable Fixes**: Get concrete Nginx, Apache, Flask, and Express code snippets to resolve security misconfigurations.
- **Multi-Vector Analysis**: Inspects HTTP headers, TLS/SSL certificates, cookies, DNS trust records, and HTML/SRI content.
- **Pre-Launch Focus**: Built for localhost, staging, and CI environments, not just public websites.

## Screenshots

![WardLint home page](https://raw.githubusercontent.com/Kub0xKu5h4l/wardlint/main/docs/screenshots/web-home.png)

![WardLint scan result](https://raw.githubusercontent.com/Kub0xKu5h4l/wardlint/main/docs/screenshots/web-result.png)

## Installation

```bash
pip install wardlint
# Or with web UI support:
pip install "wardlint[web]"
```

To install from GitHub:
```bash
pip install git+https://github.com/Kub0xKu5h4l/wardlint.git
```

## Usage

### CLI Scanner
```bash
wardlint scan https://example.com --format json
wardlint scan https://example.com --format sarif --output results.sarif --fail-under 80
wardlint scan http://127.0.0.1:5000 --allow-private  # For private/internal/staging sites
```

- Formats: `text`, `json`, `sarif` (SARIF 2.1.0 output for CI/CD and GitHub code scanning).
- Exit codes:
  - `0`: Scan completed and score met `--fail-under` threshold.
  - `1`: Scan completed but score was below `--fail-under`.
  - `2`: Invalid target URL or scan error.

### Web UI
```bash
pip install "wardlint[web]"
wardlint web --host 127.0.0.1 --port 5000
```
- Results pages feature download buttons for PDF reports, JSON exports, and SARIF 2.1.0 reports.

### GitHub Action
Integrate WardLint into your CI/CD pipeline using the official GitHub Action:
```yaml
- name: Run WardLint Security Scan
  uses: Kub0xKu5h4l/wardlint@v1.0.1
  with:
    target: 'http://127.0.0.1:5001'
    output-format: 'sarif'
    output-file: 'wardlint-results.sarif'
    allow-private: 'true'
```

### Docker
```bash
docker build -t wardlint .
docker run --rm wardlint scan https://example.com
```

## What It Checks Today
- **Security Headers & Values**: Presence and strength validation for CSP, HSTS (max-age, includeSubDomains), X-Frame-Options, X-Content-Type-Options (`nosniff`), and Referrer-Policy.
- **HTML & SRI Audit**: Subresource Integrity (SRI) on external scripts/stylesheets, mixed content detection on HTTPS pages, `target=_blank` link safety (`rel="noopener"`), and insecure form action/password checks.
- **DNS Trust & Security.txt**: SPF, DMARC, and CAA DNS record checks across domain hierarchies, plus `/.well-known/security.txt` validation.
- **TLS/SSL Certificate**: HTTPS encryption status, issuer, expiry date, validity.
- **Cookies**: Secure, HttpOnly, and SameSite flag analysis.
- **Redirects**: HTTP-to-HTTPS upgrade checks and redirect chains.
- **Scoring & Reporting**: 0-100 security score, risk level classification, and PDF report generation via web UI.
- **Remediation & Mapping**: OWASP Top 10 and CWE mapping for findings, plus actionable fix snippets (Nginx, Apache, Flask, Express).

## Safety & Design
- **Passive by default**: Performs GET/HEAD requests, TLS handshakes, and DNS lookups only. No exploitation, brute-forcing, or payload injection.
- **Strict SSRF Protection**: Public mode blocks private, loopback, and link-local IP addresses with DNS rebinding TOCTOU mitigation (sequential fallback across validated IPs without re-resolution).
- WardLint focuses on static configuration and policy checks rather than dynamic vulnerability exploitation. Unlike heavy penetration-testing proxies or interactive application security testing tools, WardLint is optimized for rapid, automated pre-launch gating.

## Roadmap & Docs
- Refer to [Roadmap](https://github.com/Kub0xKu5h4l/wardlint/blob/main/docs/ROADMAP.md) and [TODO](https://github.com/Kub0xKu5h4l/wardlint/blob/main/docs/TODO.md) for complete milestone tracking and planned extensions.

## Development & Testing
```bash
python -m venv venv
venv\Scripts\activate
pip install -e ".[dev,web]"
python -m pytest
ruff check .
```

## License
MIT License. Copyright (c) 2026 Kushal Pradhan. See [LICENSE](https://github.com/Kub0xKu5h4l/wardlint/blob/main/LICENSE) for details.
