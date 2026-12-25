from wardlint.checks.header_values import scan_header_values


def test_header_values_hsts_secure():
    headers = {'Strict-Transport-Security': 'max-age=31536000; includeSubDomains'}
    findings = scan_header_values(headers)
    assert not any(f['status'] == 'Weak' or f['status'] == 'Invalid' for f in findings)


def test_header_values_hsts_weak():
    headers = {'Strict-Transport-Security': 'max-age=1000'}
    findings = scan_header_values(headers)
    assert any(f['check_name'] == 'HSTS Configuration' and f['status'] == 'Weak' for f in findings)


def test_header_values_csp_weak():
    headers = {'Content-Security-Policy': "default-src 'self' 'unsafe-inline' *"}
    findings = scan_header_values(headers)
    assert any(f['check_name'] == 'CSP Security Directives' and f['status'] == 'Weak' for f in findings)


def test_header_values_x_frame_options():
    headers = {'X-Frame-Options': 'INVALID'}
    findings = scan_header_values(headers)
    assert any(f['check_name'] == 'X-Frame-Options Value' and f['status'] == 'Invalid' for f in findings)


def test_header_values_referrer_policy():
    headers = {'Referrer-Policy': 'unsafe-url'}
    findings = scan_header_values(headers)
    assert any(f['check_name'] == 'Referrer-Policy Value' and f['status'] == 'Weak' for f in findings)


def test_header_values_x_content_type_options():
    headers = {'X-Content-Type-Options': 'nosniff'}
    findings = scan_header_values(headers)
    assert not any(f['status'] == 'Invalid' for f in findings)

    headers_bad = {'X-Content-Type-Options': 'sniff'}
    findings_bad = scan_header_values(headers_bad)
    assert any(f['check_name'] == 'X-Content-Type-Options Value' and f['status'] == 'Invalid' for f in findings_bad)


def test_header_values_csp_strict():
    headers = {'Content-Security-Policy': "default-src 'self'"}
    findings = scan_header_values(headers)
    assert not any(f['status'] in ('Weak', 'Invalid') for f in findings)


def test_header_values_x_frame_options_valid():
    headers = {'X-Frame-Options': 'DENY'}
    findings = scan_header_values(headers)
    assert not any(f['status'] in ('Weak', 'Invalid') for f in findings)


def test_header_values_referrer_policy_secure():
    headers = {'Referrer-Policy': 'no-referrer'}
    findings = scan_header_values(headers)
    assert not any(f['status'] in ('Weak', 'Invalid') for f in findings)
