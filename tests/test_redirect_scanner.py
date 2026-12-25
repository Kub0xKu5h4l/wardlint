from wardlint.checks.redirects import scan_redirects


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
