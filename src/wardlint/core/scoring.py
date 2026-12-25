# calculates the overall score (0-100) and risk label from scan findings
def calculate_score(findings):
    score = 100

    # TODO: move these point values to a config file later if needed
    deductions = {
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

    deducted_checks = set()

    for finding in findings:
        check_name = finding.get('check_name', '')
        status = finding.get('status', '')
        category = finding.get('category', '')

        # header checks
        if category == 'Security Headers' and status == 'Missing':
            if check_name == 'Content-Security-Policy' and 'Content-Security-Policy' not in deducted_checks:
                score -= deductions['Missing Content-Security-Policy']
                deducted_checks.add('Content-Security-Policy')
            elif check_name == 'Strict-Transport-Security' and 'Strict-Transport-Security' not in deducted_checks:
                score -= deductions['Missing Strict-Transport-Security']
                deducted_checks.add('Strict-Transport-Security')
            elif check_name == 'X-Frame-Options' and 'X-Frame-Options' not in deducted_checks:
                score -= deductions['Missing X-Frame-Options']
                deducted_checks.add('X-Frame-Options')
            elif check_name == 'X-Content-Type-Options' and 'X-Content-Type-Options' not in deducted_checks:
                score -= deductions['Missing X-Content-Type-Options']
                deducted_checks.add('X-Content-Type-Options')

        # new checks (Weak, Invalid, Missing, Insecure)
        if status in ('Weak', 'Invalid', 'Missing', 'Insecure') and check_name in deductions and check_name not in deducted_checks:
            score -= deductions[check_name]
            deducted_checks.add(check_name)

        # ssl / https checks
        if category == 'SSL / HTTPS':
            if check_name == 'HTTPS Encryption' and status == 'Disabled' and 'HTTPS Encryption' not in deducted_checks:
                score -= deductions['HTTPS disabled']
                deducted_checks.add('HTTPS Encryption')
            elif status in ('Expired', 'Invalid / Error', 'Invalid', 'Failed') and check_name not in deducted_checks:
                score -= deductions['SSL expired or invalid']
                deducted_checks.add(check_name)

        # TODO: handle sites with lots of cookies so score doesn't drop too fast
        if category == 'Cookie Security' and status == 'Missing':
            if 'Secure Flag' in check_name and check_name not in deducted_checks:
                score -= deductions['Cookie Secure missing']
                deducted_checks.add(check_name)
            elif 'HttpOnly Flag' in check_name and check_name not in deducted_checks:
                score -= deductions['Cookie HttpOnly missing']
                deducted_checks.add(check_name)
            elif 'SameSite Flag' in check_name and check_name not in deducted_checks:
                score -= deductions['Cookie SameSite missing']
                deducted_checks.add(check_name)

    score = max(0, score)

    if score >= 80:
        risk_level = 'Low Risk'
    elif score >= 50:
        risk_level = 'Medium Risk'
    else:
        risk_level = 'High Risk'

    return score, risk_level
