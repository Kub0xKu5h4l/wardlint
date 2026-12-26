# WardLint Roadmap

## Phase 1: Foundation & Characterization (COMPLETED)
- **Goal**: Transform monolithic SecureScan Flask app into reusable library with CLI and web UI front-ends without behavior changes.
- **Key Deliverables**:
  - Comprehensive characterization tests (54 tests passing).
  - Src-layout packaging (`src/wardlint/`).
  - Decoupled core engine (`run_scan`).
  - CLI front-end (`wardlint scan`, `wardlint web`) with JSON output and `--fail-under`.
  - Flask app factory and environment-based configuration.

## Phase 2: Safety Hardening (COMPLETED)
- **Goal**: Harden fetcher, redirect-hop validation, and local/staging scan modes.
- **Key Deliverables**:
  - Redirect-hop validation and rebinding protection.
  - `getaddrinfo` / IPv6 support.
  - Explicit local/staging scan mode flags (`allow_private`).
  - Dependency audit.

## Phase 3: Extended Security Checks (COMPLETED)
- **Goal**: Expand security check coverage beyond presence/absence.
- **Key Deliverables**:
  - Header value strength validation (HSTS max-age, CSP strictness).
  - HTML / SRI (Subresource Integrity) audit.
  - DNS trust checks (SPF, DMARC, CAA, security.txt).
  - example.com score: 50 before, 44 after (CAA and security.txt missing).

## Phase 4: Remediation, Mapping & Results (COMPLETED)
- **Goal**: Actionable fix suggestions, standard mapping, overridable scoring rules, and comprehensive Web UI & PDF reporting.
- **Key Deliverables**:
  - OWASP Top 10:2025 and CWE mapping module (`src/wardlint/mapping/`).
  - Actionable fix code snippet generator (`src/wardlint/remediation/`) for Nginx, Apache, Flask, Express (headers/cookies) and guidance (TLS, HTML/SRI, DNS).
  - Engine and CLI integration showing references and fix snippets for failing findings.
  - Configurable scoring rules table (`DEFAULT_DEDUCTIONS`, `calculate_score(findings, deductions=...)`).
  - Phase 4c Web UI results integration (OWASP/CWE references, auto-escaped `<pre>` fix snippet blocks) and PDF report generation (full-width remediation sections splitting across pages).

## Phase 5: CI & Ecosystem Integration (COMPLETED)
- **Goal**: CI-native reporting and containerization.
- **Key Deliverables**:
  - SARIF 2.1.0 and JSON report outputs (`--format sarif`, `--format json`).
  - Web UI download endpoints & buttons for PDF, JSON, and SARIF reports.
  - Vulnerable local test application (`examples/vulnerable-site/`) with characterization tests.
  - GitHub Action (`action.yml`) and CI workflow (`.github/workflows/wardlint.yml`) with build artifact upload and tolerant code scanning integration.
  - Secure non-root Dockerfile container image.

## Phase 6: Documentation & Release (COMPLETED)
- **Goal**: Public open-source release (MIT).
- **Key Deliverables**:
  - Comprehensive README, LICENSE, CONTRIBUTING, SECURITY, and CHANGELOG.
  - Security hardening (IP pinning / DNS-rebinding TOCTOU closure, dependency audit and upgrades via pip-audit).
  - CI/CD workflow (`ci.yml`) for Python 3.11 and 3.12.
  - PyPI release readiness (sdist, wheel, twine check, clean-venv install test).
