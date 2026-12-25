# Phase 4c - Web UI and PDF catch-up

Read CLAUDE.md. Plan mode first; wait for approval. Branch: phase-4c/web-results.

## Goal
The web UI and PDF show what the engine already does. Scores, check logic, database schema and existing test expectations must not change.

## Steps (one commit each, tests first, stop after each and wait for "next")
1. Text: home page cards and About page cover all current checks (header values, TLS, cookies, redirects, HTML/SRI, DNS trust). Recommendations for passing SPF/DMARC findings no longer say "Configure...".
2. Results page (new scans and history): show OWASP/CWE references and fix snippets for failing findings. Derive them at display time with get_references/get_fix from check name and status, so no schema change. Snippets in copy-friendly <pre> blocks, autoescaped, never |safe.
3. PDF: add the same references and fixes for failing findings. Escape all text for ReportLab; long lines must wrap inside the page.
4. Docs: README, docs/ROADMAP.md, docs/TODO.md.

## Rules
Use Edit on existing files. No new dependencies. Tests offline, temp database and reports directory. Run venv/Scripts/python.exe -m pytest and venv/Scripts/python.exe -m ruff check . before every commit. If an existing test fails, stop and report. Out-of-scope problems go in docs/TODO.md.

## Out of scope
Visual redesign, SARIF, GitHub Action, Docker, API.

## Acceptance
pytest and ruff clean; old and new scans show references and fixes; PDF opens and is readable; scores unchanged.
