# Changelog

All notable changes to WardLint will be documented in this file.

## [1.0.1] - 2026-12-27

### Fixed
- CLI crashed without the web extra: `pip install wardlint` (no `[web]`) now works; `web` prints `Web UI needs Flask: pip install 'wardlint[web]'` and exits 2 when Flask is missing.

## [1.0.0] - 2026-12-27

### Security
- Closed DNS rebinding TOCTOU gap across fetch, security.txt, and TLS checks by pinning validated IPs in exact `getaddrinfo` order with sequential fallback and no re-resolution.
- Upgraded dependencies (`requests>=2.33.0`, `urllib3>=2.8.0`, `dnspython==2.9.2`, `Flask>=3.1.3`, `reportlab==4.2.5`).

### Code Quality
- Removed module-level Flask app instantiation side effect in `web/app.py`. All app initialization now occurs inside `create_app()`.
- Modernized TLS datetime handling (replaced `datetime.utcnow()` with `datetime.now(UTC)`).

### CI/CD
- Added `.github/workflows/ci.yml` running `pytest` and `ruff` on Python 3.11 and 3.12.
- Updated GitHub Actions and Docker configurations for Python 3.11+.

### Packaging & Metadata
- MIT License added with Copyright (c) 2026 Kushal Pradhan.
- Added CONTRIBUTING.md, SECURITY.md, and CHANGELOG.md.
- Updated pyproject.toml (`requires-python >=3.11`, `setuptools>=77`).
