import json
import sys

import pytest

from wardlint.cli import main
from wardlint.core.models import Finding, ScanResult


def test_cli_scan_with_flask_blocked(monkeypatch, capsys):
    """scan works when Flask is import-blocked (base install, no web extra)."""
    mock_result = ScanResult(
        url="https://example.com",
        final_url="https://example.com",
        status_code=200,
        response_time=0.1,
        server_header="Test",
        content_type="text/html",
        https_enabled="Yes",
        ssl_valid="Valid",
        score=90,
        risk_level="Low Risk",
        findings=[
            Finding(
                title="Content-Security-Policy",
                category="Security Headers",
                status="Missing",
                severity="Medium",
                description="CSP missing",
                recommendation="Add CSP",
            )
        ],
    )
    monkeypatch.setattr('wardlint.cli.run_scan', lambda url: mock_result)
    monkeypatch.setitem(sys.modules, 'flask', None)
    monkeypatch.setattr(sys, 'argv', ['wardlint', 'scan', 'https://example.com', '--format', 'json'])

    with pytest.raises(SystemExit) as excinfo:
        main()
    assert excinfo.value.code == 0

    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data['score'] == 90


def test_cli_web_missing_flask_prints_message_and_exits_2(monkeypatch, capsys):
    """web prints the missing-Flask message and exits 2 when Flask is absent."""
    monkeypatch.setitem(sys.modules, 'flask', None)
    monkeypatch.setitem(sys.modules, 'wardlint.web.app', None)
    monkeypatch.setattr(sys, 'argv', ['wardlint', 'web'])

    with pytest.raises(SystemExit) as excinfo:
        main()
    assert excinfo.value.code == 2

    captured = capsys.readouterr()
    assert "Web UI needs Flask: pip install 'wardlint[web]'" in captured.err
