import json
import sys

import pytest

from wardlint.cli import main
from wardlint.core.engine import run_scan
from wardlint.core.models import Finding, ScanResult


class FakeResponseObj:
    def __init__(self, headers=None):
        self.headers = headers or {}
        self.cookies = []


def test_run_scan_fills_references_and_fixes(monkeypatch):
    monkeypatch.setattr('wardlint.core.engine.validate_url', lambda url: (True, 'https://example.com', None))
    monkeypatch.setattr('wardlint.core.engine.scan_info', lambda url: {
        'success': True,
        'final_url': url,
        'status_code': 200,
        'response_time': 0.1,
        'server_header': 'TestServer',
        'content_type': 'text/html',
        'response_obj': FakeResponseObj({'Content-Security-Policy': "default-src 'self'"}),
    })
    monkeypatch.setattr('wardlint.core.engine.scan_headers', lambda headers: [
        {'category': 'Security Headers', 'check_name': 'Content-Security-Policy', 'status': 'Present',
         'severity': 'Info', 'description': 'CSP present', 'recommendation': 'OK'},
        {'category': 'Security Headers', 'check_name': 'Strict-Transport-Security', 'status': 'Missing',
         'severity': 'Medium', 'description': 'HSTS missing', 'recommendation': 'Add HSTS'}
    ])
    monkeypatch.setattr('wardlint.core.engine.scan_header_values', lambda headers: [])
    monkeypatch.setattr('wardlint.core.engine.scan_ssl', lambda url, resolved_ips=None: {'findings': [], 'https_enabled': 'Yes', 'ssl_valid': 'Valid'})
    monkeypatch.setattr('wardlint.core.engine.scan_cookies', lambda resp: [])
    monkeypatch.setattr('wardlint.core.engine.scan_redirects', lambda info: [
        {'category': 'Redirects & Navigation', 'check_name': 'Redirect Chain Length', 'status': 'Normal',
         'severity': 'Info', 'description': '0 redirect(s)', 'recommendation': 'OK'}
    ])
    monkeypatch.setattr('wardlint.core.engine.scan_html_audit', lambda body, url: [])
    monkeypatch.setattr('wardlint.core.engine.scan_dns_trust', lambda url, allow_private=False: [])

    result = run_scan('https://example.com')
    for f in result.findings:
        if f.status in ('Present', 'Info', 'Valid', 'Normal', 'No Cookies', 'Enabled', 'Yes', 'Unknown'):
            assert f.references == []
            assert f.fix is None
        else:
            assert isinstance(f.references, list)
            assert len(f.references) > 0
            assert isinstance(f.fix, dict)


def test_cli_json_and_text_include_references_and_fixes(monkeypatch, capsys):
    mock_result = ScanResult(
        url="https://example.com",
        final_url="https://example.com",
        status_code=200,
        response_time=0.1,
        server_header="Test",
        content_type="text/html",
        https_enabled="Yes",
        ssl_valid="Valid",
        score=80,
        risk_level="Low Risk",
        findings=[
            Finding(
                title="Content-Security-Policy",
                category="Security Headers",
                status="Missing",
                severity="Medium",
                description="CSP missing",
                recommendation="Add CSP",
                references=["OWASP A02:2025", "CWE-693"],
                fix={"nginx": "add_header Content-Security-Policy ..."}
            ),
            Finding(
                title="Redirect Chain Length",
                category="Redirects & Navigation",
                status="Normal",
                severity="Info",
                description="Normal",
                recommendation="OK",
                references=[],
                fix=None
            )
        ]
    )
    monkeypatch.setattr('wardlint.cli.run_scan', lambda url, **kw: mock_result)

    # Test JSON format
    monkeypatch.setattr(sys, 'argv', ['wardlint', 'scan', 'https://example.com', '--format', 'json'])
    with pytest.raises(SystemExit) as excinfo:
        main()
    assert excinfo.value.code == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data['findings'][0]['references'] == ["OWASP A02:2025", "CWE-693"]
    assert data['findings'][0]['fix'] == {"nginx": "add_header Content-Security-Policy ..."}
    assert data['findings'][1]['references'] == []
    assert data['findings'][1]['fix'] is None

    # Test Text format
    monkeypatch.setattr(sys, 'argv', ['wardlint', 'scan', 'https://example.com', '--format', 'text'])
    with pytest.raises(SystemExit) as excinfo:
        main()
    assert excinfo.value.code == 0
    captured = capsys.readouterr()
    assert "References:" in captured.out
    assert "Fix:" in captured.out
    assert "OWASP A02:2025" in captured.out
    assert "nginx:" in captured.out


def test_cli_text_fix_snippet_formatting(monkeypatch, capsys):
    mock_result = ScanResult(
        url="https://example.com",
        final_url="https://example.com",
        status_code=200,
        response_time=0.1,
        server_header="Test",
        content_type="text/html",
        https_enabled="Yes",
        ssl_valid="Valid",
        score=80,
        risk_level="Low Risk",
        findings=[
            Finding(
                title="Content-Security-Policy",
                category="Security Headers",
                status="Missing",
                severity="Medium",
                description="CSP missing",
                recommendation="Add CSP",
                references=[],
                fix={"nginx": "# comment\nadd_header CSP \"value\" always;"}
            )
        ]
    )
    monkeypatch.setattr('wardlint.cli.run_scan', lambda url, **kw: mock_result)
    monkeypatch.setattr(sys, 'argv', ['wardlint', 'scan', 'https://example.com', '--format', 'text'])

    with pytest.raises(SystemExit) as excinfo:
        main()
    assert excinfo.value.code == 0
    captured = capsys.readouterr()
    output = captured.out
    assert "      nginx:" in output
    assert "        # comment" in output
    assert "        add_header CSP \"value\" always;" in output
