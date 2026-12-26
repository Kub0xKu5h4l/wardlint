from wardlint.checks.redirects import scan_redirects
from wardlint.core.fetch import scan_info


def test_scan_redirects_no_redirect():
    info_res = {'redirect_count': 0, 'target_url': 'https://example.com', 'final_url': 'https://example.com'}
    findings = scan_redirects(info_res)
    assert len(findings) == 1
    assert findings[0]['status'] == 'Normal'

def test_scan_redirects_http_to_https():
    info_res = {'redirect_count': 1, 'target_url': 'http://example.com', 'final_url': 'https://example.com'}
    findings = scan_redirects(info_res)
    assert len(findings) == 2
    assert findings[0]['status'] == 'Enabled'
    assert findings[1]['status'] == 'Normal'

def test_scan_info_max_redirects_exceeded(monkeypatch):
    class MockResp:
        def __init__(self, status_code, headers, url):
            self.status_code = status_code
            self.headers = headers
            self.url = url
            self.is_redirect = status_code in (301, 302, 303, 307, 308)
            self.content = b"redirect"

    # Mock requests.get to return a redirect loop
    monkeypatch.setattr('requests.Session.get', lambda self, url, **kwargs: MockResp(302, {'Location': 'https://example.com/loop'}, url))
    monkeypatch.setattr('wardlint.core.fetch.validate_url', lambda url, **kwargs: (True, url, ''))

    res = scan_info('https://example.com')
    assert res['success'] is False
    assert 'Maximum redirect hops' in res['error']

