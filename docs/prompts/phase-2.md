# Phase 2 - Safety hardening and local mode

Read CLAUDE.md. Plan mode first; wait for approval. Branch: phase-2/safety.

## Goal
Make target handling safe and add an explicit local mode, without changing checks or scoring.

## Steps (one commit each, tests first)
1. Tests for core/target.py: IPv6 (::1, fc00::/7, fe80::), IPv4-mapped IPv6, decimal/hex IP forms, userinfo tricks, `localhost.`, DNS returning several addresses (any private one blocks in public mode). No real DNS.
2. target.py: resolve with socket.getaddrinfo (IPv4 + IPv6), block private/loopback/link-local/reserved/multicast addresses in public mode.
3. Redirect validation: fetch must follow redirects manually (max 5 hops), validating every hop through target.py; a hop to a blocked address fails the scan.
4. Local mode: `--allow-private` CLI flag, and WARDLINT_ALLOW_PRIVATE=1; the web app never enables it. Prints a clear warning.
5. Fetch-once snapshot: fetch returns one immutable snapshot (final URL, status, headers, cookies, body, hops) that checks consume.
6. Remove the import-time `app = create_app()` shim; web/CLI call create_app() explicitly.
7. Dependency audit: run pip-audit, log findings in docs/TODO.md, no version changes unless approved.

## Out of scope
New checks, scoring changes, UI text changes, GitHub Action.

## Acceptance
pytest and ruff clean; all new tests offline; scan http://localhost fails without --allow-private and works with it; every redirect hop validated.
