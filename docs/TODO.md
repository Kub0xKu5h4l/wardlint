# WardLint TODOs & Characterization Notes

Captured during Phase 1:
- `config.py` vs `load_config()`: File-relative path resolution currently assumes repo checkout structure (`src/wardlint/core/config.py` relative to project root). Needs package installation path support in Phase 2.
- Naming: Templates, PDFs, and database file (`database/securescan.db`) retain legacy names (`SecureScan`) as specified in Phase 1 scope.
- URL Validator: Uses `socket.gethostbyname` which only resolves IPv4. (Todo: switch to `socket.getaddrinfo` for IPv6 support).
- Score Calculator: Point deductions are hardcoded in dictionary; moving to config/settings is TODO.
- Header Scanner: Only checks header presence/absence, does not validate header value strength (e.g. HSTS max-age, weak CSP).
- Module-level `app = create_app()` shim and routes ignoring factory config (causes module-level import side effect printing secret-key warning on CLI runs).
- Legacy SecureScan names in UI/PDF/User-Agent.
- Requests/chardet dependency version warning in pytest output.
