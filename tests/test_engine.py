import pytest

from wardlint.core.engine import FetchError, ValidationError, run_scan
from wardlint.core.models import ScanResult


class FakeResponseObj:
    def __init__(self, headers=None):
        self.headers = headers or {}

@pytest.fixture(autouse=True)
def block_fetch(monkeypatch):
    monkeypatch.setattr('wardlint.core.engine.validate_url', lambda url: (True, 'https://example.com', None))
    monkeypatch.setattr('wardlint.core.engine.scan_info', lambda url: {
        'success': True,
        'final_url': url,
        'status_code': 200,
        'response_time': 0.1,
        'server_header': 'TestServer',
        'content_type': 'text/html',
        'response_obj': FakeResponseObj({'X-Content-Type-Options': 'nosniff'}),
    })
    monkeypatch.setattr('wardlint.core.engine.scan_headers', lambda headers: [
        {'category': 'Security Headers', 'check_name': 'Strict-Transport-Security', 'status': 'Missing',
         'severity': 'Medium', 'description': 'HSTS missing', 'recommendation': 'Add HSTS'}
    ])
    monkeypatch.setattr('wardlint.core.engine.scan_ssl', lambda url, resolved_ips=None: {'findings': [], 'https_enabled': 'Yes', 'ssl_valid': 'Valid'})
    monkeypatch.setattr('wardlint.core.engine.scan_cookies', lambda resp: [
        {'category': 'Cookie Security', 'check_name': "'s' - Secure Flag", 'status': 'Missing',
         'severity': 'Medium', 'description': 'Secure missing', 'recommendation': 'Set Secure'}
    ])
    monkeypatch.setattr('wardlint.core.engine.scan_redirects', lambda info: [
        {'category': 'Redirects & Navigation', 'check_name': 'Redirect Chain Length', 'status': 'Normal',
         'severity': 'Info', 'description': '0 redirect(s)', 'recommendation': 'OK'}
    ])

def test_run_scan_returns_scan_result(monkeypatch):
    result = run_scan('https://example.com')
    assert isinstance(result, ScanResult)
    assert result.url == 'https://example.com'
    assert result.status_code == 200
    # Expected score is 75 due to 25 points total deductions from one missing HSTS header (15 pts) and one missing secure cookie flag (10 pts).
    assert result.score == 75

def test_run_scan_matches_check_sequence(monkeypatch):
    result = run_scan('https://example.com')
    names = [f.title for f in result.findings]
    assert len(names) == 3
    assert result.findings[0].category == 'Security Headers'
    assert result.findings[1].category == 'Cookie Security'
    assert result.findings[2].category == 'Redirects & Navigation'

def test_run_scan_invalid_url(monkeypatch):
    monkeypatch.setattr('wardlint.core.engine.validate_url', lambda url: (False, None, 'Private address'))
    with pytest.raises(ValidationError):
        run_scan('http://localhost')

def test_run_scan_fetch_failure(monkeypatch):
    monkeypatch.setattr('wardlint.core.engine.scan_info', lambda url: {'success': False, 'error': 'Connection refused'})
    with pytest.raises(FetchError):
        run_scan('https://example.com')

def test_run_scan_ssl_validation_used(monkeypatch):
    captured = {}
    def fake_scan_ssl(url, resolved_ips=None):
        captured['url'] = url
        return {'findings': [], 'https_enabled': 'Yes', 'ssl_valid': 'Valid'}
    monkeypatch.setattr('wardlint.core.engine.scan_ssl', fake_scan_ssl)
    run_scan('https://example.com')
    assert captured['url'] == 'https://example.com'

def test_run_scan_passes_full_ip_list(monkeypatch):
    from wardlint.core.target import ValidationResult
    captured = {}
    def fake_scan_ssl(url, resolved_ips=None):
        captured['url'] = url
        captured['resolved_ips'] = resolved_ips
        return {'findings': [], 'https_enabled': 'Yes', 'ssl_valid': 'Valid'}
    monkeypatch.setattr('wardlint.core.engine.validate_url', lambda url, **kwargs: ValidationResult(True, url, '', ['1.2.3.4', '5.6.7.8']))
    monkeypatch.setattr('wardlint.core.engine.scan_ssl', fake_scan_ssl)
    run_scan('https://example.com')
    assert captured['resolved_ips'] == ['1.2.3.4', '5.6.7.8']
