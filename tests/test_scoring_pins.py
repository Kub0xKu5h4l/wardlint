from wardlint.core.scoring import calculate_score


def test_pin_core_headers_per_finding():
    # Content-Security-Policy (15) * 2 = 30 deduction -> score 70 (Medium Risk)
    findings = [
        {'category': 'Security Headers', 'check_name': 'Content-Security-Policy', 'status': 'Missing'},
        {'category': 'Security Headers', 'check_name': 'Content-Security-Policy', 'status': 'Missing'},
    ]
    score, risk = calculate_score(findings)
    assert score == 70
    assert risk == 'Medium Risk'


def test_pin_all_core_headers():
    findings = [
        {'category': 'Security Headers', 'check_name': 'Content-Security-Policy', 'status': 'Missing'}, # 15
        {'category': 'Security Headers', 'check_name': 'Strict-Transport-Security', 'status': 'Missing'}, # 15
        {'category': 'Security Headers', 'check_name': 'X-Frame-Options', 'status': 'Missing'}, # 10
        {'category': 'Security Headers', 'check_name': 'X-Content-Type-Options', 'status': 'Missing'}, # 10
    ]
    score, risk = calculate_score(findings)
    assert score == 50
    assert risk == 'Medium Risk'


def test_pin_ssl_deductions():
    # HTTPS disabled (25) + SSL expired (30) = 55 deduction -> score 45
    findings = [
        {'category': 'SSL / HTTPS', 'check_name': 'HTTPS Encryption', 'status': 'Disabled'},
        {'category': 'SSL / HTTPS', 'check_name': 'SSL Certificate Expiry', 'status': 'Expired'},
    ]
    score, risk = calculate_score(findings)
    assert score == 45
    assert risk == 'High Risk'


def test_pin_cookie_deductions_per_finding():
    # Cookie Secure missing (10) * 2 = 20 deduction -> score 80
    findings = [
        {'category': 'Cookie Security', 'check_name': "Cookie 'a' - Secure Flag", 'status': 'Missing'},
        {'category': 'Cookie Security', 'check_name': "Cookie 'b' - Secure Flag", 'status': 'Missing'},
    ]
    score, risk = calculate_score(findings)
    assert score == 80
    assert risk == 'Low Risk'


def test_pin_once_per_check_name_deductions():
    # HSTS Configuration (5) duplicated should only deduct 5 once
    findings = [
        {'category': 'Security Headers', 'check_name': 'HSTS Configuration', 'status': 'Weak'},
        {'category': 'Security Headers', 'check_name': 'HSTS Configuration', 'status': 'Weak'},
    ]
    score, risk = calculate_score(findings)
    assert score == 95
    assert risk == 'Low Risk'


def test_pin_all_once_per_check_name_deductions():
    check_names = [
        'HSTS Configuration',
        'CSP Security Directives',
        'X-Frame-Options Value',
        'Referrer-Policy Value',
        'X-Content-Type-Options Value',
        'Missing SRI Integrity',
        'Mixed Content',
        'Unsafe Target Blank',
        'Insecure Form Action',
        'SPF Record',
        'DMARC Record',
        'CAA Record',
        'security.txt',
    ]
    # Sum of deductions: 5+5+5+3+5+5+10+3+10+5+5+3+3 = 67 deduction -> score 33
    findings = [{'check_name': cn, 'status': 'Missing'} for cn in check_names]
    score, risk = calculate_score(findings)
    assert score == 33
    assert risk == 'High Risk'


def test_pin_risk_thresholds_and_floor():
    # Threshold 80 -> Low Risk
    score_80_exact, risk_80_exact = calculate_score([
        {'category': 'Security Headers', 'check_name': 'Content-Security-Policy', 'status': 'Missing'}, # 15
        {'check_name': 'HSTS Configuration', 'status': 'Weak'} # 5
    ])
    assert score_80_exact == 80
    assert risk_80_exact == 'Low Risk'

    # Score 79 -> Medium Risk
    score_79_exact, risk_79_exact = calculate_score([
        {'category': 'Security Headers', 'check_name': 'X-Frame-Options', 'status': 'Missing'},
        {'check_name': 'HSTS Configuration', 'status': 'Weak'},
        {'check_name': 'Referrer-Policy Value', 'status': 'Weak'},
        {'check_name': 'Unsafe Target Blank', 'status': 'Insecure'},
    ])
    assert score_79_exact == 79
    assert risk_79_exact == 'Medium Risk'

    # Threshold 50 -> Medium Risk
    score_50, risk_50 = calculate_score([
        {'category': 'Security Headers', 'check_name': 'Content-Security-Policy', 'status': 'Missing'}, # 15
        {'category': 'Security Headers', 'check_name': 'Strict-Transport-Security', 'status': 'Missing'}, # 15
        {'category': 'Security Headers', 'check_name': 'X-Frame-Options', 'status': 'Missing'}, # 10
        {'category': 'Security Headers', 'check_name': 'X-Content-Type-Options', 'status': 'Missing'}, # 10
    ])
    assert score_50 == 50
    assert risk_50 == 'Medium Risk'

    # Score 49 -> High Risk
    score_49_exact, risk_49_exact = calculate_score([
        {'category': 'SSL / HTTPS', 'check_name': 'SSL Certificate Expiry', 'status': 'Expired'}, # 30
        {'category': 'Security Headers', 'check_name': 'Content-Security-Policy', 'status': 'Missing'}, # 15
        {'check_name': 'Referrer-Policy Value', 'status': 'Weak'}, # 3
        {'check_name': 'Unsafe Target Blank', 'status': 'Insecure'}, # 3 -> total 51
    ])
    assert score_49_exact == 49
    assert risk_49_exact == 'High Risk'

    # Floor at 0
    score_0, risk_0 = calculate_score([
        {'category': 'SSL / HTTPS', 'check_name': 'HTTPS Encryption', 'status': 'Disabled'}, # 25
        {'category': 'SSL / HTTPS', 'check_name': 'SSL Certificate Expiry', 'status': 'Expired'}, # 30
        {'category': 'Security Headers', 'check_name': 'Content-Security-Policy', 'status': 'Missing'}, # 15
        {'category': 'Security Headers', 'check_name': 'Strict-Transport-Security', 'status': 'Missing'}, # 15
        {'category': 'Security Headers', 'check_name': 'X-Frame-Options', 'status': 'Missing'}, # 10
        {'category': 'Security Headers', 'check_name': 'X-Content-Type-Options', 'status': 'Missing'}, # 10 -> total 105 -> 0
    ])
    assert score_0 == 0
    assert risk_0 == 'High Risk'
