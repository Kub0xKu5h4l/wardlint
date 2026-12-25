# WardLint TODOs & Characterization Notes

## Phase 1 Status: COMPLETED
- Characterization tests, package layout (`src/wardlint/`), library core engine (`run_scan`), CLI (`wardlint scan`, `wardlint web`), Flask factory, and environment-based configuration implemented and verified (54 passing tests).

## Phase 2 & Future TODOs:
- `config.py` vs `load_config()`: File-relative path resolution currently assumes repo checkout structure (`src/wardlint/core/config.py` relative to project root). Needs package installation path support in Phase 2.
- Naming: Templates, PDFs, and database file (`database/securescan.db`) retain legacy names (`SecureScan`) as specified in Phase 1 scope.
- URL Validator: Uses `socket.gethostbyname` which only resolves IPv4. (Todo: switch to `socket.getaddrinfo` for IPv6 support).
- Score Calculator: Point deductions are hardcoded in dictionary; moving to config/settings is TODO.
- Header Scanner: Only checks header presence/absence, does not validate header value strength (e.g. HSTS max-age, weak CSP).
- Module-level `app = create_app()` shim and routes ignoring factory config (causes module-level import side effect printing secret-key warning on CLI runs).
- Requests/chardet dependency version warning in pytest output.
- Legacy SecureScan names in UI templates, PDF filenames and the User-Agent string (rename in a later phase; DB file rename needs a migration).
