# Phase 1 - Tests, package layout, library + CLI (NO behavior change)

Read `CLAUDE.md` first and follow it. Enter plan mode: inspect the repo, then propose a step-by-step plan
and wait for my approval. Do not edit anything before I approve.

## Goal
Turn the v1 Flask project into an installable package with a reusable core library, a CLI and tests,
while scanning behavior, scores and the database schema stay **exactly** the same.

## Preconditions (verify, do not assume)
- Current branch is `refactor/core` and the working tree is clean. If not, stop and tell me.
- `master` and tag `v1-original` exist and must stay untouched.

## Step 1 - Characterization tests (before moving any code)
Add `tests/` with pytest (add pytest and ruff as dev dependencies). Capture CURRENT behavior:
- `score_calculator`: table-driven cases for every deduction, clamping at 0, and the risk bands (>=80 / >=50 / <50).
- `header_scanner`: all headers present, all missing, and mixed cases.
- `cookie_scanner`: hand-built `requests.Response` objects with different Set-Cookie flag combinations.
- `redirect_scanner`: fake `info_res` dicts (http->https, no redirect, several hops).
- `url_validator`: table of URLs (public, private IPv4, loopback, `.local`, bad schemes, userinfo tricks).
  Monkeypatch `socket.gethostbyname`; never use real DNS.
- No test may touch the network. Skip `ssl_scanner` network paths; test only its pure logic if any.
Record what the code does today, even where it looks wrong. If something looks like a bug, add a comment and an entry
in `docs/TODO.md` - do not fix it. Commit: "test: characterization tests for v1 behavior".

## Step 2 - Package layout (move, do not rewrite)
Use `git mv` so history is kept. Create `src/wardlint/` and move:
- `scanners/info_scanner.py` -> `core/fetch.py`; `scanners/url_validator.py` -> `core/target.py`;
  `scanners/score_calculator.py` -> `core/scoring.py`
- `scanners/header_scanner.py`, `cookie_scanner.py`, `redirect_scanner.py`, `ssl_scanner.py` -> `checks/`
  (`headers.py`, `cookies.py`, `redirects.py`, `tls.py`)
- `reports/pdf_generator.py` -> `reporting/pdf.py`
- SQL and `init_db` from `app.py` -> `storage/sqlite.py` (same schema, same SQL)
- `templates/`, `static/` -> `web/templates/`, `web/static/`; `app.py` -> `web/app.py`
Function names and return shapes stay identical. Update imports only. Tests must still pass. Commit per move.

## Step 3 - Models and engine
- `core/models.py`: `Finding` and `ScanResult` dataclasses. `Finding` has the 6 v1 fields plus optional `id`,
  `evidence`, `fix`, `references`. Provide `from_dict()` / `to_dict()` so legacy dict shapes still work.
- `core/engine.py`: `run_scan(url) -> ScanResult` that performs EXACTLY what the `/scan` route does today
  (validate -> fetch -> headers -> ssl -> cookies -> redirects -> score). The Flask route then calls the engine.
- Add tests that `run_scan` gives the same findings and score as the old sequence, using a mocked fetch.

## Step 4 - Config and web app hygiene
- `core/config.py`: settings read from environment, no directories created at import time (create them at startup).
- `web/app.py`: `create_app()` factory. `SECRET_KEY` from `WARDLINT_SECRET_KEY`, else a random per-process key
  with a logged warning. `debug` only when `WARDLINT_DEBUG=1`; default off.
- Replace the global `urllib3.disable_warnings()` with warning suppression scoped to the one `verify=False` call.
- Keep all routes, templates and PDF output working the same.

## Step 5 - CLI and packaging
- `cli.py` with `python -m wardlint scan <url> [--format text|json] [--fail-under N] [--output PATH]` and
  `python -m wardlint web`. Exit codes: 0 ok, 1 score below `--fail-under`, 2 invalid target or error.
  JSON output is `ScanResult.to_dict()`. Use the same target validation as the web app (no private targets yet).
- `pyproject.toml` (src layout, `requires-python >= 3.10`, script entry `wardlint`, extras `web` and `dev`),
  ruff config, `.gitattributes` (`* text=auto eol=lf`), `docs/TODO.md` listing the TODO comments found in the code.
- Do NOT add a LICENSE yet. Do not touch dependency versions.

## Out of scope for Phase 1 (write to `docs/TODO.md` instead)
SSRF/redirect/DNS hardening, local-target mode, new checks, scoring changes, UI changes, schema changes,
dependency upgrades, CI workflow, README rewrite.

## Acceptance criteria
1. `python -m pytest` passes and `ruff check .` is clean.
2. Characterization tests give identical results before and after the moves.
3. A copy of an existing `database/securescan.db` opens and lists old scans correctly (test with a temp copy).
4. The web app starts, `/`, `/scan` (mocked in tests), `/result/<id>`, `/reports`, `/download/<id>`, `/about` work,
   and PDFs still generate.
5. `python -m wardlint scan https://example.com --format json` returns valid JSON (I will run this one manually).
6. One commit per step, clear messages, nothing pushed.

## Final report
List: files moved, new files, every deviation from this prompt and why, test results, and anything you
found that belongs in `docs/TODO.md`.
