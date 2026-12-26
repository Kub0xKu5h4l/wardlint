# Phase 5 - CI integration

Read CLAUDE.md. Branch: phase-5/ci-sarif. One plan, then do all steps without stopping, one commit each, tests first.

1. Packaging: a non-editable install runs the CLI and web app outside the repo; database and reports go to a writable, configurable location. Keep existing repo-checkout defaults.
2. SARIF 2.1.0: --format sarif for failing findings, with OWASP/CWE and help text; works with --output and --fail-under. Each result has a location GitHub code scanning accepts.
3. Web UI: JSON and SARIF download buttons on the results page, built from stored findings.
4. examples/vulnerable-site: a small local site with deliberate passive-check failures.
5. action.yml plus a workflow that scans the example site with --allow-private.
6. Dockerfile running as non-root.
7. README, ROADMAP, TODO.

Rules: no scoring or check logic changes; no changes to existing test expectations; offline tests; ruff and pytest before each commit; use Edit on existing files; no push.
Stop only if a test fails or something needs a decision. At the end, list anything not verified (for example Docker or the Action).
