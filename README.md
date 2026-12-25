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
wardlint scan https://example.com --format json --fail-under 80
```
- Exit codes:
  - `0`: Scan completed and score met `--fail-under` threshold.
  - `1`: Scan completed but score was below `--fail-under`.
  - `2`: Invalid target URL or scan error.

### Web UI
```bash
wardlint web --host 127.0.0.1 --port 5000
```

## What It Checks Today
- **Security Headers**: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, etc.
- **TLS/SSL Certificate**: HTTPS encryption status, issuer, expiry date, validity.
- **Cookies**: Secure, HttpOnly, and SameSite flag analysis.
- **Redirects**: HTTP-to-HTTPS upgrade checks and redirect chains.
- **Scoring**: 0-100 security score and risk level classification.
- **Reporting**: PDF report generation via web UI.

## Safety
- **Passive by default**: Performs GET/HEAD requests, TLS handshakes, and DNS lookups only. No exploitation, brute-forcing, or payload injection.
- Public mode blocks private, loopback, and link-local IP addresses.

## Roadmap & Planned Features
- **Phase 2**: Safety hardening (redirect-hop validation, IPv6/getaddrinfo, local/staging mode).
- **Phase 3**: New checks (header value strength validation, HTML/SRI audit, DNS trust checks like SPF/DMARC).
- **Phase 4**: Auto-fix code snippets (Nginx, Apache, Flask, Express) and OWASP/CWE mapping.
- **Phase 5**: JSON/SARIF output, GitHub Action integration.

## Origin
WardLint evolved from **SecureScan**, a monolithic Flask application (preserved on tag `v1-original`). Refactored into a modular library with clean src-layout packaging, reusable core engine, CLI, and web UI.

## Development & Testing
```bash
python -m pytest
ruff check .
```

## License
MIT (LICENSE file added at release)
