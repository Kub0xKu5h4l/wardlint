# Phase 4 - Remediation and mapping

Read CLAUDE.md. Plan mode first; wait for approval. Branch: phase-4/remediation.

## Goal
Every finding gets OWASP/CWE references and, where possible, a copy-paste fix. Scoring rules live in one place. Scores, existing check logic, legacy v1 keys and expected test values must not change.

## Steps (one commit each, tests first, stop after each and wait for "next")
1. Mapping (src/wardlint/mapping/): check_name -> OWASP Top 10:2025 category and CWE ID, filled into Finding.references. A test fails if any finding type has no mapping. The plan must list the full table.
2. Fixes (src/wardlint/remediation/): snippets for Nginx, Apache, Flask and Express for header and cookie findings; plain guidance or example records for TLS, HTML and DNS findings. Filled into Finding.fix. Snippets are static text: never insert data from the scanned site. The plan must state the shape of the fix field.
3. Wire both into engine.run_scan and show them in JSON and CLI text output.
4. Scoring: first add tests that pin current scores, then move all deductions into one rules table that callers can override. Defaults stay identical, including per-finding vs once-per-check_name behavior.
5. Update README, docs/ROADMAP.md and docs/TODO.md.

## Rules
Use Edit, not Write, on existing files. No new dependencies. No network or DNS in tests. Run venv/Scripts/python.exe -m pytest and venv/Scripts/python.exe -m ruff check . before every commit. Out-of-scope problems go in docs/TODO.md.

## Out of scope
SARIF, GitHub Action, Docker, web UI and PDF changes.

## Acceptance
pytest and ruff clean; every finding type has references; header and cookie findings have all four snippets; scores unchanged for unchanged inputs.
