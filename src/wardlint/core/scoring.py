# calculates the overall score (0-100) and risk label from scan findings
DEFAULT_DEDUCTIONS = {
    'Missing Content-Security-Policy': 15,
    'Missing Strict-Transport-Security': 15,
    'Missing X-Frame-Options': 10,
    'Missing X-Content-Type-Options': 10,
    'HTTPS disabled': 25,
    'SSL expired or invalid': 30,
    'Cookie Secure missing': 10,
    'Cookie HttpOnly missing': 10,
    'Cookie SameSite missing': 5,
    'HSTS Configuration': 5,
    'CSP Security Directives': 5,
    'X-Frame-Options Value': 5,
    'Referrer-Policy Value': 3,
    'X-Content-Type-Options Value': 5,
    'Missing SRI Integrity': 5,
    'Mixed Content': 10,
    'Unsafe Target Blank': 3,
    'Insecure Form Action': 10,
    'SPF Record': 5,
    'DMARC Record': 5,
    'CAA Record': 3,
    'security.txt': 3,
}


def calculate_score(findings, deductions=None):
    score = 100

    deductions_map = dict(DEFAULT_DEDUCTIONS)
    if deductions is not None:
        for k, v in deductions.items():
            if k not in deductions_map:
                raise ValueError(f"Unknown deduction key: {k}")
            deductions_map[k] = v
    deductions = deductions_map

    deducted_new_checks = set()

    for finding in findings:
        check_name = finding.get('check_name', '')
        status = finding.get('status', '')
        category = finding.get('category', '')

        # header checks
        if category == 'Security Headers' and status == 'Missing':
            if check_name == 'Content-Security-Policy':
                score -= deductions['Missing Content-Security-Policy']
            elif check_name == 'Strict-Transport-Security':
                score -= deductions['Missing Strict-Transport-Security']
            elif check_name == 'X-Frame-Options':
                score -= deductions['Missing X-Frame-Options']
            elif check_name == 'X-Content-Type-Options':
                score -= deductions['Missing X-Content-Type-Options']

        # new checks (Weak, Invalid, Missing, Insecure)
        if status in ('Weak', 'Invalid', 'Missing', 'Insecure') and check_name in deductions and check_name not in deducted_new_checks:
            score -= deductions[check_name]
            deducted_new_checks.add(check_name)

        # ssl / https checks
        if category == 'SSL / HTTPS':
            if check_name == 'HTTPS Encryption' and status == 'Disabled':
                score -= deductions['HTTPS disabled']
            elif status in ('Expired', 'Invalid / Error', 'Invalid', 'Failed'):
                score -= deductions['SSL expired or invalid']

        # TODO: handle sites with lots of cookies so score doesn't drop too fast
        if category == 'Cookie Security' and status == 'Missing':
            if 'Secure Flag' in check_name:
                score -= deductions['Cookie Secure missing']
            elif 'HttpOnly Flag' in check_name:
                score -= deductions['Cookie HttpOnly missing']
            elif 'SameSite Flag' in check_name:
                score -= deductions['Cookie SameSite missing']

    score = max(0, score)

    if score >= 80:
        risk_level = 'Low Risk'
    elif score >= 50:
        risk_level = 'Medium Risk'
    else:
        risk_level = 'High Risk'

    return score, risk_level
