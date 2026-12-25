# Phase 3 - New checks

Read CLAUDE.md. Plan mode first; wait for approval. Branch: phase-3/checks.

## Goal
Add new checks that each take already-fetched data and return list[Finding]. Existing checks, scoring deductions for existing findings, and expected test values must not change.

## Steps (one commit each, tests first, no real network or DNS in tests)
1. Header value validation (checks/header_values.py): HSTS max-age >= 15552000 and includeSubDomains noted, CSP flags unsafe-inline / unsafe-eval / wildcard sources, X-Frame-Options valid values, Referrer-Policy not unsafe-url, X-Content-Type-Options exactly nosniff. Runs only on headers that are present.
2. HTML audit (checks/html_audit.py) from the fetched body (parse with BeautifulSoup): external scripts/styles without SRI integrity attribute, mixed content (http:// resources on https pages), target=_blank links without rel noopener, forms posting to http:// or with password fields on non-https pages.
3. DNS trust (checks/dns_trust.py): SPF, DMARC, CAA via a clearly named mockable resolver helper using the standard library or an approved dependency; security.txt fetched through the same target policy (/.well-known/security.txt). Skipped cleanly in local mode and for IP targets.
4. Wire new checks into engine.run_scan so findings appear in CLI/JSON/web output. Add scoring deductions ONLY for new finding types, in a way that leaves scores of existing characterization tests unchanged for unchanged inputs (new checks that find nothing deduct nothing).
5. Update README "what it checks" section.

## Rules
Passive only (GET, DNS lookups). New findings use the Finding model with severity, recommendation and evidence. Any new dependency needs approval first; prefer none.

## Out of scope
Fix snippets, OWASP/CWE mapping, SARIF, GitHub Action.

## Acceptance
pytest and ruff clean; all new tests offline; example.com score behavior documented before/after; each new check has pass and fail tests.
