# WardLint TODOs & Characterization Notes

Captured during Phase 1:
- `config.py` vs `load_config()`: File-relative path resolution currently assumes repo checkout structure (`src/wardlint/core/config.py` relative to project root). Needs package installation path support in Phase 2.
- Naming: Templates, PDFs, and database file (`database/securescan.db`) retain legacy names (`SecureScan`) as specified in Phase 1 scope.
