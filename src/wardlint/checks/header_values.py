# check response header values for security posture
def scan_header_values(response_headers):
    headers_lower = {k.lower(): v for k, v in response_headers.items()}
    findings = []

    # 1. HSTS check
    hsts = headers_lower.get('strict-transport-security')
    if hsts:
        hsts_lower = hsts.lower()
        max_age = 0
        has_subdomains = 'includesubdomains' in hsts_lower
        for part in hsts_lower.split(';'):
            part = part.strip()
            if part.startswith('max-age='):
                try:
                    max_age = int(part.split('=')[1].strip())
                except (ValueError, IndexError):
                    pass
        if max_age < 15552000 or not has_subdomains:
            findings.append({
                'category': 'Security Headers',
                'check_name': 'HSTS Configuration',
                'status': 'Weak',
                'severity': 'Medium',
                'description': f"HSTS header value '{hsts}' is weak (max-age < 15552000 or missing includeSubDomains).",
                'recommendation': 'Set HSTS max-age to at least 15552000 (180 days) and include includeSubDomains.',
                'value': hsts
            })

    # 2. CSP weak directives check
    csp = headers_lower.get('content-security-policy')
    if csp:
        csp_lower = csp.lower()
        weak_indicators = []
        if "'unsafe-inline'" in csp_lower:
            weak_indicators.append("'unsafe-inline'")
        if "'unsafe-eval'" in csp_lower:
            weak_indicators.append("'unsafe-eval'")
        # Check for wildcard sources like '*' or 'http:' / 'https:' wildcards
        # We can check if '*' appears as a standalone source or directive value
        import re
        if re.search(r'\s\*\s|;\s*\*\s|^\*\s|\s\*$', csp_lower) or csp_lower.strip() == '*':
            weak_indicators.append("wildcard '*'")

        if weak_indicators:
            findings.append({
                'category': 'Security Headers',
                'check_name': 'CSP Security Directives',
                'status': 'Weak',
                'severity': 'Medium',
                'description': f"Content-Security-Policy contains weak directives: {', '.join(weak_indicators)}.",
                'recommendation': 'Avoid unsafe-inline, unsafe-eval, and wildcard sources in CSP.',
                'value': csp
            })

    # 3. X-Frame-Options value check
    xfo = headers_lower.get('x-frame-options')
    if xfo:
        xfo_val = xfo.strip().upper()
        # valid values: DENY, SAMEORIGIN, or starting with ALLOW-FROM
        if xfo_val not in ('DENY', 'SAMEORIGIN') and not xfo_val.startswith('ALLOW-FROM'):
            findings.append({
                'category': 'Security Headers',
                'check_name': 'X-Frame-Options Value',
                'status': 'Invalid',
                'severity': 'Medium',
                'description': f"X-Frame-Options header has invalid value '{xfo}'.",
                'recommendation': 'Set X-Frame-Options to DENY or SAMEORIGIN.',
                'value': xfo
            })

    # 4. Referrer-Policy value check
    ref = headers_lower.get('referrer-policy')
    if ref:
        ref_val = ref.strip().lower()
        if ref_val == 'unsafe-url':
            findings.append({
                'category': 'Security Headers',
                'check_name': 'Referrer-Policy Value',
                'status': 'Weak',
                'severity': 'Low',
                'description': "Referrer-Policy is set to 'unsafe-url', leaking full URLs.",
                'recommendation': 'Use a secure Referrer-Policy such as strict-origin-when-cross-origin.',
                'value': ref
            })

    # 5. X-Content-Type-Options value check
    xcto = headers_lower.get('x-content-type-options')
    if xcto and xcto.strip().lower() != 'nosniff':
        findings.append({
            'category': 'Security Headers',
            'check_name': 'X-Content-Type-Options Value',
            'status': 'Invalid',
            'severity': 'Low',
            'description': f"X-Content-Type-Options header value '{xcto}' is not 'nosniff'.",
            'recommendation': 'Set X-Content-Type-Options to exactly nosniff.',
            'value': xcto
        })

    return findings
