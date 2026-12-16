# check response cookies for Secure, HttpOnly and SameSite flags
def scan_cookies(requests_response):
    cookies = requests_response.cookies
    findings = []

    if not cookies or len(cookies) == 0:
        findings.append({
            'category': 'Cookie Security',
            'check_name': 'Initial Response Cookies',
            'status': 'No Cookies',
            'severity': 'Info',
            'description': 'No cookies found in initial response.',
            'recommendation': 'No action needed if application does not use session cookies on initial landing.'
        })
        return findings

    for cookie in cookies:
        cookie_name = cookie.name

        if not cookie.secure:
            findings.append({
                'category': 'Cookie Security',
                'check_name': f"Cookie '{cookie_name}' - Secure Flag",
                'status': 'Missing',
                'severity': 'Medium',
                'description': f"Cookie '{cookie_name}' is missing the 'Secure' attribute.",
                'recommendation': f"Set 'Secure' attribute on cookie '{cookie_name}' so it is only transmitted over HTTPS."
            })
        else:
            findings.append({
                'category': 'Cookie Security',
                'check_name': f"Cookie '{cookie_name}' - Secure Flag",
                'status': 'Present',
                'severity': 'Info',
                'description': f"Cookie '{cookie_name}' has 'Secure' attribute set.",
                'recommendation': 'Cookie is protected against transmission over unencrypted connections.'
            })

        # requests stores HttpOnly inside _rest in some versions
        is_httponly = getattr(cookie, 'has_nonstandard_attr', lambda x: False)('HttpOnly') or getattr(cookie, 'httponly', False) or ('httponly' in [k.lower() for k in getattr(cookie, '_rest', {}).keys()])
        if not is_httponly:
            findings.append({
                'category': 'Cookie Security',
                'check_name': f"Cookie '{cookie_name}' - HttpOnly Flag",
                'status': 'Missing',
                'severity': 'Medium',
                'description': f"Cookie '{cookie_name}' is missing the 'HttpOnly' attribute.",
                'recommendation': f"Set 'HttpOnly' attribute on cookie '{cookie_name}' to prevent client-side JavaScript access and mitigate XSS session hijacking."
            })
        else:
            findings.append({
                'category': 'Cookie Security',
                'check_name': f"Cookie '{cookie_name}' - HttpOnly Flag",
                'status': 'Present',
                'severity': 'Info',
                'description': f"Cookie '{cookie_name}' has 'HttpOnly' attribute set.",
                'recommendation': 'Cookie is protected against client-side script access.'
            })

        # TODO: maybe check SameSite=None without Secure flag too
        samesite_val = cookie._rest.get('SameSite') or cookie._rest.get('samesite')
        if not samesite_val:
            findings.append({
                'category': 'Cookie Security',
                'check_name': f"Cookie '{cookie_name}' - SameSite Flag",
                'status': 'Missing',
                'severity': 'Low',
                'description': f"Cookie '{cookie_name}' does not specify a 'SameSite' attribute.",
                'recommendation': f"Set 'SameSite=Lax' or 'SameSite=Strict' on cookie '{cookie_name}' to protect against Cross-Site Request Forgery (CSRF)."
            })
        else:
            findings.append({
                'category': 'Cookie Security',
                'check_name': f"Cookie '{cookie_name}' - SameSite Flag",
                'status': 'Present',
                'severity': 'Info',
                'description': f"Cookie '{cookie_name}' has SameSite={samesite_val}.",
                'recommendation': 'SameSite flag is configured.'
            })

    return findings
