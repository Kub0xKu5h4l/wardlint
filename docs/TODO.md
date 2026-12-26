# WardLint TODOs & Characterization Notes

## Phase 1 Status: COMPLETED
- Characterization tests, package layout (`src/wardlint/`), library core engine (`run_scan`), CLI (`wardlint scan`, `wardlint web`), Flask factory, and environment-based configuration implemented and verified (54 passing tests).

## Phase 2 & Future TODOs:
- ~~`config.py` vs `load_config()`: File-relative path resolution currently assumes repo checkout structure (`src/wardlint/core/config.py` relative to project root). Needs package installation path support~~ (Fixed in Phase 5 via non-editable install detection and `~/.wardlint/` fallback).
- Naming: Only the legacy database filename (`database/securescan.db`) remains (retained per migration policy; UI, PDFs, User-Agent, and branding successfully renamed to WardLint).
- DNS-rebinding gap (TOCTOU): There is a time-of-check to time-of-use (TOCTOU) window between validating a URL/IP in `validate_url` and executing the HTTP request in `fetch.py` where DNS could rebind. Fully closing this requires pinning the resolved IP in requests/urllib3 connection adapter.
- ~~Score Calculator: Point deductions are hardcoded in dictionary; moving to config/settings is TODO~~ (Fixed in Phase 4 via `DEFAULT_DEDUCTIONS` and overridable `calculate_score`).
- ~~Header Scanner: Only checks header presence/absence, does not validate header value strength (e.g. HSTS max-age, weak CSP)~~ (Fixed in Phase 3 via `header_values.py`).
- ~~Web UI and PDF reports do not currently display OWASP/CWE references or remediation fix snippets~~ (Fixed in Phase 4c).
- CLI scanning does not expose a scoring override flag (overrides are programmatic via `calculate_score(findings, deductions=...)`).
- Module-level `app = create_app()` shim and routes ignoring factory config (causes module-level import side effect printing secret-key warning on CLI runs).
- Requests/chardet/charset_normalizer dependency version warning (RequestsDependencyWarning) seen on CLI scans and pytest output due to urllib3 v2 vs requests/chardet version mismatch.
- ~~Passing SPF/DMARC findings still say "Configure..."~~ (Fixed in Phase 4c).
- ~~The About page's list of checks is outdated~~ (Fixed in Phase 4c).
- PDF report remediation section utilizes ReportLab flowable paragraphs and tables that split naturally across pages without table-cell overflow.

## Phase 2 Dependency Audit (`pip-audit`):
- `pip-audit` identified known vulnerabilities in installed dependencies (`flask`, `pillow`, `requests`, `urllib3`). Per Phase 2 policy, `requirements.txt` and `pyproject.toml` are not modified during this phase; dependency version upgrades are scheduled for a later hardening phase.

