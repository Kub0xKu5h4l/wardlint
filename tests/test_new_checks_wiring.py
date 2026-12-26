from wardlint.core.engine import run_scan
from wardlint.core.scoring import calculate_score


def test_scoring_new_deductions_individually():
    deductions_map = {
        'HSTS Configuration': ('Security Headers', 'HSTS Configuration', 'Weak', 95),
        'CSP Security Directives': ('Security Headers', 'CSP Security Directives', 'Weak', 95),
        'X-Frame-Options Value': ('Security Headers', 'X-Frame-Options Value', 'Invalid', 95),
        'Referrer-Policy Value': ('Security Headers', 'Referrer-Policy Value', 'Weak', 97),
        'X-Content-Type-Options Value': ('Security Headers', 'X-Content-Type-Options Value', 'Invalid', 95),
        'Missing SRI Integrity': ('HTML / SRI Audit', 'Missing SRI Integrity', 'Missing', 95),
        'Mixed Content': ('HTML / SRI Audit', 'Mixed Content', 'Insecure', 90),
        'Unsafe Target Blank': ('HTML / SRI Audit', 'Unsafe Target Blank', 'Insecure', 97),
        'Insecure Form Action': ('HTML / SRI Audit', 'Insecure Form Action', 'Insecure', 90),
        'SPF Record': ('DNS Trust', 'SPF Record', 'Missing', 95),
        'DMARC Record': ('DNS Trust', 'DMARC Record', 'Missing', 95),
        'CAA Record': ('DNS Trust', 'CAA Record', 'Missing', 97),
        'security.txt': ('DNS Trust', 'security.txt', 'Missing', 97),
    }
    for check_name, (cat, check, status, expected_score) in deductions_map.items():
        finding = {'category': cat, 'check_name': check, 'status': status}
        score, _ = calculate_score([finding])
        assert score == expected_score, f"Failed for deduction {check_name}: got {score}, expected {expected_score}"


def test_scoring_repeated_findings_deduct_once():
    findings = [
        {'category': 'DNS Trust', 'check_name': 'SPF Record', 'status': 'Missing'},
        {'category': 'DNS Trust', 'check_name': 'SPF Record', 'status': 'Missing'},
    ]
    score, _ = calculate_score(findings)
    assert score == 95  # Deducted only once (5 points)


def test_scoring_present_info_deduct_nothing():
    findings = [
        {'category': 'DNS Trust', 'check_name': 'SPF Record', 'status': 'Present'},
        {'category': 'DNS Trust', 'check_name': 'DMARC Record', 'status': 'Info'},
    ]
    score, _ = calculate_score(findings)
    assert score == 100


def test_cookie_security_deducts_per_finding():
    findings = [
        {'category': 'Cookie Security', 'check_name': "Cookie 'session' - Secure Flag", 'status': 'Missing'},
        {'category': 'Cookie Security', 'check_name': "Cookie 'session' - Secure Flag", 'status': 'Missing'},
    ]
    score, _ = calculate_score(findings)
    assert score == 80  # 10 points each -> 20 total


def test_engine_passes_allow_private(monkeypatch):
    passed_args = []

    def mock_scan_info(url, allow_private=False):
        class MockResp:
            def __init__(self, u):
                self.status_code = 200
                self.headers = {}
                self.cookies = {}
                self.content = b"<html></html>"
                self.url = u
            def close(self):
                pass
        return {
            'success': True,
            'target_url': url,
            'final_url': url,
            'status_code': 200,
            'response_time': 0.1,
            'server_header': 'Test',
            'content_type': 'text/html',
            'page_size_bytes': 100,
            'page_size_str': '100 Bytes',
            'redirect_count': 0,
            'response_obj': MockResp(url)
        }

    def mock_scan_dns_trust(url, allow_private=False):
        passed_args.append(allow_private)
        return []

    monkeypatch.setattr('wardlint.core.engine.scan_info', mock_scan_info)
    monkeypatch.setattr('wardlint.core.engine.scan_dns_trust', mock_scan_dns_trust)
    monkeypatch.setattr('wardlint.core.engine.scan_ssl', lambda url, resolved_ips=None: {'findings': [], 'https_enabled': 'Yes', 'ssl_valid': 'Valid'})
    monkeypatch.setattr('wardlint.core.engine.validate_url', lambda url, allow_private=False: (True, url, ''))

    run_scan('https://127.0.0.1', allow_private=True)
    assert True in passed_args


def test_run_scan_html_sri_finding(monkeypatch):
    class MockResp:
        def __init__(self, u):
            self.status_code = 200
            self.headers = {}
            self.cookies = {}
            self.content = b'<html><head><script src="https://cdn.other.com/script.js"></script></head><body></body></html>'
            self.url = u
        def close(self):
            pass

    def mock_scan_info(url, allow_private=False):
        return {
            'success': True,
            'target_url': url,
            'final_url': url,
            'status_code': 200,
            'response_time': 0.1,
            'server_header': 'Test',
            'content_type': 'text/html',
            'page_size_bytes': 100,
            'page_size_str': '100 Bytes',
            'redirect_count': 0,
            'response_obj': MockResp(url)
        }

    monkeypatch.setattr('wardlint.core.engine.scan_info', mock_scan_info)
    monkeypatch.setattr('wardlint.core.engine.scan_ssl', lambda url, resolved_ips=None: {'findings': [], 'https_enabled': 'Yes', 'ssl_valid': 'Valid'})
    monkeypatch.setattr('wardlint.core.engine.validate_url', lambda url, allow_private=False: (True, url, ''))

    result = run_scan('https://example.com')
    finding_titles = {f.title for f in result.findings}
    assert 'Missing SRI Integrity' in finding_titles
