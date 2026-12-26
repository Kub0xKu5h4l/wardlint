import json
import sys

import pytest

from wardlint.cli import main
from wardlint.core.engine import ValidationError
from wardlint.core.models import Finding, ScanResult


def test_cli_scan_json_success(monkeypatch, capsys):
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
                recommendation="Add CSP"
            )
        ]
    )
    monkeypatch.setattr('wardlint.cli.run_scan', lambda url: mock_result)
    monkeypatch.setattr(sys, 'argv', ['wardlint', 'scan', 'https://example.com', '--format', 'json'])

    with pytest.raises(SystemExit) as excinfo:
        main()
    assert excinfo.value.code == 0

    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data['score'] == 90
    assert data['url'] == 'https://example.com'

def test_cli_scan_fail_under(monkeypatch):
    mock_result = ScanResult(
        url="https://example.com",
        final_url="https://example.com",
        status_code=200,
        response_time=0.1,
        server_header="Test",
        content_type="text/html",
        https_enabled="Yes",
        ssl_valid="Valid",
        score=50,
        risk_level="Medium Risk",
        findings=[]
    )
    monkeypatch.setattr('wardlint.cli.run_scan', lambda url: mock_result)
    monkeypatch.setattr(sys, 'argv', ['wardlint', 'scan', 'https://example.com', '--fail-under', '70'])

    with pytest.raises(SystemExit) as excinfo:
        main()
    assert excinfo.value.code == 1

def test_cli_scan_fail_under_pass(monkeypatch):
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
        findings=[]
    )
    monkeypatch.setattr('wardlint.cli.run_scan', lambda url: mock_result)
    monkeypatch.setattr(sys, 'argv', ['wardlint', 'scan', 'https://example.com', '--fail-under', '70'])

    with pytest.raises(SystemExit) as excinfo:
        main()
    assert excinfo.value.code == 0

def test_cli_scan_text_format(monkeypatch, capsys):
    mock_result = ScanResult(
        url="https://example.com",
        final_url="https://example.com",
        status_code=200,
        response_time=0.1,
        server_header="Test",
        content_type="text/html",
        https_enabled="Yes",
        ssl_valid="Valid",
        score=85,
        risk_level="Low Risk",
        findings=[
            Finding(
                title="Content-Security-Policy",
                category="Security Headers",
                status="Missing",
                severity="Medium",
                description="CSP missing",
                recommendation="Add CSP"
            )
        ]
    )
    monkeypatch.setattr('wardlint.cli.run_scan', lambda url: mock_result)
    monkeypatch.setattr(sys, 'argv', ['wardlint', 'scan', 'https://example.com', '--format', 'text'])

    with pytest.raises(SystemExit) as excinfo:
        main()
    assert excinfo.value.code == 0

    captured = capsys.readouterr()
    assert "Content-Security-Policy" in captured.out
    assert "85 / 100" in captured.out

def test_cli_scan_error(monkeypatch):
    from wardlint.core.engine import ValidationError
    monkeypatch.setattr('wardlint.cli.run_scan', lambda url: (_ for _ in ()).throw(ValidationError("Invalid URL")))
    monkeypatch.setattr(sys, 'argv', ['wardlint', 'scan', 'invalid'])

    with pytest.raises(SystemExit) as excinfo:
        main()
    assert excinfo.value.code == 2

def test_cli_scan_allow_private(monkeypatch):
    mock_result = ScanResult(
        url="http://localhost",
        final_url="http://localhost",
        status_code=200,
        response_time=0.1,
        server_header="Test",
        content_type="text/html",
        https_enabled="No",
        ssl_valid="N/A",
        score=90,
        risk_level="Low Risk",
        findings=[]
    )
    monkeypatch.setattr('wardlint.cli.run_scan', lambda url, allow_private=False, **_kwargs: mock_result if allow_private else (_ for _ in ()).throw(ValidationError("Prohibited")))
    monkeypatch.setattr(sys, 'argv', ['wardlint', 'scan', 'http://localhost', '--allow-private'])

    with pytest.raises(SystemExit) as excinfo:
        main()
    assert excinfo.value.code == 0

def test_cli_scan_sarif_format(monkeypatch, capsys):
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
                title="Missing Header",
                category="Security Headers",
                status="Missing",
                severity="High",
                description="Header missing",
                recommendation="Add header"
            )
        ]
    )
    monkeypatch.setattr('wardlint.cli.run_scan', lambda url, **_: mock_result)
    monkeypatch.setattr(sys, 'argv', ['wardlint', 'scan', 'https://example.com', '--format', 'sarif'])

    with pytest.raises(SystemExit) as excinfo:
        main()
    assert excinfo.value.code == 0

    captured = capsys.readouterr()
    sarif = json.loads(captured.out)
    assert sarif['version'] == '2.1.0'
    assert len(sarif['runs'][0]['results']) == 1


