# WardLint - Pre-Launch Security Auditor

WardLint is a passive web security auditor that helps you identify and fix security vulnerabilities before deploying your web applications. Run a single command to get plain-English findings with actionable fixes, not just generic alerts.

## What It Does

- **One Command Audit**: Run `wardlint scan <url>` to analyze any web application
- **Actionable Fixes**: Get concrete Nginx/Apache/Flask/Express code snippets to fix issues
- **Multi-Vector Analysis**: Checks HTTP headers, TLS certificates, cookies, DNS, and HTML content
- **Pre-Launch Focus**: Designed as a security gate before deployment, not just for public sites
- **Plain-English Results**: Understand findings without technical jargon

## Installation

### From PyPI (Recommended)
```bash
pip install wardlint
```

### From GitHub Repository
```bash
pip install git+https://github.com/kushalpradhan/wardlint.git
```

## Usage

### CLI Scanning
```bash
wardlint scan http://example.com --format json
wardlint scan https://example.com --format sarif
wardlint scan http://example.com --allow-private  # For private/internal sites
```

### Web Interface
Access the web UI at `http://localhost:5000` after running:
```bash
python -m wardlint.web.app
```

## Features

- **Comprehensive Checks**: SSL/TLS, HTTP headers, cookies, DNS, HTML content
- **Actionable Recommendations**: Specific code snippets for fixes
- **SARIF Output**: Standard format for GitHub Security tab
- **PDF Reports**: Generate detailed reports with findings and fixes
- **CI/CD Integration**: GitHub Actions available

## GitHub Action

Add this to your workflow to scan on push/pull_request:

```yaml
- name: Run WardLint Security Audit
  uses: ./
  with:
    target: 'http://127.0.0.1:5001'
    output-format: 'sarif'
    output-file: 'wardlint-results.sarif'
    allow-private: 'true'
```

## Known Limits

- Only analyzes publicly accessible content by default (private IPs blocked)
- No active scanning - only passive analysis of responses
- Limited to what the target server returns (no client-side rendering)
- Not a replacement for comprehensive penetration testing

## Comparison with Other Tools

| Tool | Active/Passive | Fixes Provided | CI Integration | Local Use |
|------|----------------|---------------|---------------|-----------|
| **WardLint** | Passive | ✅ Yes | ✅ Yes | ✅ Yes |
| OWASP ZAP | Active | ❌ No | ✅ Yes | ✅ Yes |
| Nmap | Active | ❌ No | ❌ | ✅ Yes |
| Burp Suite | Active | ❌ No | ✅ Yes | ✅ Yes |

## Support

For issues, questions, or contributions, please open a GitHub issue or submit a pull request.

© 2026 Kushal Pradhan. WardLint is MIT licensed.