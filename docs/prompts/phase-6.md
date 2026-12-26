# Phase 6 - Release readiness (GitHub + PyPI)
Read CLAUDE.md. Branch: phase-6/release. One plan, then all steps, one commit each, tests first.
1. Upgrade vulnerable dependencies found by pip-audit; fix the requests version warning.
2. Close the DNS rebinding TOCTOU gap without weakening TLS verification.
3. Remove the module-level app = create_app() side effect if still present.
4. CI workflow running pytest and ruff on Python 3.10 and 3.12; fix the phase-5* branch filter in wardlint.yml.
5. LICENSE (MIT, Copyright (c) 2026 Kushal Pradhan), CONTRIBUTING, SECURITY, CHANGELOG.
6. README: what it does, install (pip and GitHub), CLI, web, GitHub Action, Docker, screenshot placeholders, limits, honest comparison. Use absolute links so they work on PyPI.
7. Version number, PyPI metadata (author Kushal Pradhan), build sdist and wheel, twine check, clean-venv install test including web templates, ROADMAP and TODO.
Rules: no scoring or check logic changes; no changed test expectations; offline tests; no push, no publishing (I publish myself). List anything not verified.
