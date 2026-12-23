import pytest
from scanners.score_calculator import calculate_score

def test_calculate_score_perfect():
    score, risk = calculate_score([])
    assert score == 100
    assert risk == 'Low Risk'

def test_calculate_score_deductions_and_clamping():
    findings = [
        {'category': 'Security Headers', 'check_name': 'Content-Security-Policy', 'status': 'Missing'},
        {'category': 'Security Headers', 'check_name': 'Strict-Transport-Security', 'status': 'Missing'},
        {'category': 'Security Headers', 'check_name': 'X-Frame-Options', 'status': 'Missing'},
        {'category': 'Security Headers', 'check_name': 'X-Content-Type-Options', 'status': 'Missing'},
        {'category': 'SSL / HTTPS', 'check_name': 'HTTPS Encryption', 'status': 'Disabled'},
        {'category': 'SSL / HTTPS', 'check_name': 'SSL Certificate', 'status': 'Expired'},
        {'category': 'Cookie Security', 'check_name': 'Cookie Secure Flag', 'status': 'Missing'},
        {'category': 'Cookie Security', 'check_name': 'Cookie HttpOnly Flag', 'status': 'Missing'},
        {'category': 'Cookie Security', 'check_name': 'Cookie SameSite Flag', 'status': 'Missing'},
    ]
    # Sum: 15+15+10+10+25+30+10+10+5 = 130 deduction, clamped at 0
    score, risk = calculate_score(findings)
    assert score == 0
    assert risk == 'High Risk'

def test_risk_bands():
    assert calculate_score([{'category': 'Security Headers', 'check_name': 'Content-Security-Policy', 'status': 'Missing'}])[0] == 85
    assert calculate_score([{'category': 'SSL / HTTPS', 'check_name': 'HTTPS Encryption', 'status': 'Disabled'}])[0] == 75
    assert calculate_score([{'category': 'SSL / HTTPS', 'check_name': 'SSL Certificate', 'status': 'Expired'}])[0] == 70
