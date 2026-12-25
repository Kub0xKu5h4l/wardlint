from wardlint.checks.headers import scan_headers


def test_scan_headers_all_present():
    headers = {
        'Content-Security-Policy': "default-src 'self'",
        'Strict-Transport-Security': 'max-age=31536000',
        'X-Frame-Options': 'DENY',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'strict-origin-when-cross-origin',
        'Permissions-Policy': 'geolocation=()'
    }
    findings = scan_headers(headers)
    assert len(findings) == 6
    for f in findings:
        assert f['status'] == 'Present'

def test_scan_headers_all_missing():
    findings = scan_headers({})
    assert len(findings) == 6
    for f in findings:
        assert f['status'] == 'Missing'
