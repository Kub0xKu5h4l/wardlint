# check response headers for common security headers
def scan_headers(response_headers):
    # lowercase keys so lookup works regardless of header casing
    headers_lower = {k.lower(): v for k, v in response_headers.items()}

    # TODO: also validate header values (like HSTS max-age or weak CSP) instead of just presence
    checks = [
        {
            'name': 'Content-Security-Policy',
            'key': 'content-security-policy',
            'severity_missing': 'Medium',
            'desc': 'Controls resources (JavaScript, CSS, images) the browser is allowed to load.',
            'rec_missing': 'Add a proper Content-Security-Policy (CSP) header to reduce cross-site scripting (XSS) and data injection risks.',
            'rec_present': 'Content-Security-Policy header is configured.'
        },
        {
            'name': 'Strict-Transport-Security',
            'key': 'strict-transport-security',
            'severity_missing': 'Medium',
            'desc': 'Enforces HTTPS connections and prevents SSL stripping attacks.',
            'rec_missing': 'Add Strict-Transport-Security (HSTS) header (e.g., max-age=31536000; includeSubDomains) to force encrypted connections.',
            'rec_present': 'Strict-Transport-Security header is present.'
        },
        {
            'name': 'X-Frame-Options',
            'key': 'x-frame-options',
            'severity_missing': 'Medium',
            'desc': 'Protects against clickjacking attacks by disabling page framing.',
            'rec_missing': 'Add X-Frame-Options header (DENY or SAMEORIGIN) to prevent clickjacking attacks.',
            'rec_present': 'X-Frame-Options header is set to protect against framing.'
        },
        {
            'name': 'X-Content-Type-Options',
            'key': 'x-content-type-options',
            'severity_missing': 'Low',
            'desc': 'Prevents browsers from MIME-sniffing a response away from the declared content-type.',
            'rec_missing': 'Add X-Content-Type-Options: nosniff header to enforce declared MIME types.',
            'rec_present': 'X-Content-Type-Options header is properly set to nosniff.'
        },
        {
            'name': 'Referrer-Policy',
            'key': 'referrer-policy',
            'severity_missing': 'Low',
            'desc': 'Controls how much referrer information is included with requests.',
            'rec_missing': 'Add a Referrer-Policy header (e.g., strict-origin-when-cross-origin) to avoid leaking sensitive URL paths.',
            'rec_present': 'Referrer-Policy header is configured.'
        },
        {
            'name': 'Permissions-Policy',
            'key': 'permissions-policy',
            'severity_missing': 'Low',
            'desc': 'Restricts browser features like camera, microphone, and geolocation.',
            'rec_missing': 'Add Permissions-Policy header to explicitly disable unneeded browser capabilities.',
            'rec_present': 'Permissions-Policy header is configured.'
        }
    ]

    findings = []
    for check in checks:
        value = headers_lower.get(check['key'])
        if value:
            findings.append({
                'category': 'Security Headers',
                'check_name': check['name'],
                'status': 'Present',
                'severity': 'Info',
                'description': f"{check['desc']} Current value: '{value}'",
                'recommendation': check['rec_present'],
                'value': value
            })
        else:
            findings.append({
                'category': 'Security Headers',
                'check_name': check['name'],
                'status': 'Missing',
                'severity': check['severity_missing'],
                'description': f"{check['name']} header is missing. {check['desc']}",
                'recommendation': check['rec_missing'],
                'value': None
            })

    return findings
