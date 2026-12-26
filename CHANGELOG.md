# Changelog

All notable changes to WardLint will be documented in this file.

## [1.0.0] - 2026-12-26

### Security

- Closed DNS rebinding TOCTOU gap across fetch, security.txt, and TLS checks by pinning validated IP addresses and preventing second DNS lookups. Added offline rebinding tests.
- Upgraded `requests` from `2.31.0` to `2.32.3` (fixes PYSEC-2026-1872, PYSEC-2026-1873, PYSEC-2026-2275).
- Upgraded `urllib3` from `2.2.3` to `2.6.3` (fixes PYSEC-2026-1994, PYSEC-2026-1996, PYSEC-2026-1997, PYSEC-2026-1998, PYSEC-2026-1999).
- Upgraded `reportlab` from `4.1.0` to `4.2.5`.
- Upgraded `dnspython` from `2.8.0` to `2.6.1`.

### Code Quality

- Removed module-level Flask app instantiation side effect in `web/app.py`. All app initialization now occurs inside `create_app()`.

### CI/CD

- Added `.github/workflows/ci.yml` running `pytest` and `ruff` on Python 3.10 and 3.12.
- Updated `.github/workflows/wardlint.yml` to use `branches: [main]` for push and pull_request triggers.

### Packaging & Metadata

- MIT License added with Copyright (c) 2026 Kushal Pradhan.
- Added CONTRIBUTING.md, SECURITY.md, and CHANGELOG.md.
- Updated pyproject.toml with pinned dependency versions supporting Python >= 3.10.

## Older Versions

- `master` + tag `v1-original`: Original Flask app. Do not modify or rewrite them.
