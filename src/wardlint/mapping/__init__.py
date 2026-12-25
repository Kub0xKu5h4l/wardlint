def get_references(check_name: str, status: str) -> list[str]:
    """
    Map a check name and status to OWASP Top 10:2025 and CWE references.
    Passing or informational statuses return an empty list.
    """
    if (
        status in ('Present', 'Info', 'Valid', 'Expiring Soon', 'Normal', 'No Cookies', 'Enabled', 'Yes', 'Unknown')
        and not (check_name == 'SSL Certificate Expiry' and status == 'Expiring Soon')
        and status not in ('Expired', 'Expiring Soon')
    ):
        return []

    # Cookie checks
    if "Secure Flag" in check_name and status == 'Missing':
        return ["OWASP A02:2025", "CWE-614"]
    if "HttpOnly Flag" in check_name and status == 'Missing':
        return ["OWASP A02:2025", "CWE-1004"]
    if "SameSite Flag" in check_name and status == 'Missing':
        return ["OWASP A02:2025", "CWE-1275"]

    mapping = {
        "Content-Security-Policy": ("OWASP A02:2025", "CWE-693"),
        "Strict-Transport-Security": ("OWASP A02:2025", "CWE-319"),
        "X-Frame-Options": ("OWASP A02:2025", "CWE-1021"),
        "X-Content-Type-Options": ("OWASP A02:2025", "CWE-693"),
        "Referrer-Policy": ("OWASP A02:2025", "CWE-200"),
        "Permissions-Policy": ("OWASP A02:2025", "CWE-693"),
        "HSTS Configuration": ("OWASP A02:2025", "CWE-319"),
        "CSP Security Directives": ("OWASP A02:2025", "CWE-693"),
        "X-Frame-Options Value": ("OWASP A02:2025", "CWE-1021"),
        "Referrer-Policy Value": ("OWASP A02:2025", "CWE-200"),
        "X-Content-Type-Options Value": ("OWASP A02:2025", "CWE-693"),
        "HTTPS Encryption": ("OWASP A04:2025", "CWE-319"),
        "SSL Certificate Expiry": ("OWASP A04:2025", "CWE-295"),
        "SSL Certificate Verification": ("OWASP A04:2025", "CWE-295"),
        "SSL Connection": ("OWASP A04:2025", "CWE-319"),
        "SSL Check": ("OWASP A04:2025", "CWE-295"),
        "HTTP to HTTPS Upgrade": ("OWASP A02:2025", "CWE-319"),
        "Excessive Redirects": ("OWASP A02:2025", "CWE-693"),
        "Missing SRI Integrity": ("OWASP A08:2025", "CWE-353"),
        "Mixed Content": ("OWASP A04:2025", "CWE-319"),
        "Unsafe Target Blank": ("OWASP A02:2025", "CWE-1022"),
        "Insecure Form Action": ("OWASP A04:2025", "CWE-319"),
        "SPF Record": ("OWASP A02:2025", "CWE-290"),
        "DMARC Record": ("OWASP A02:2025", "CWE-290"),
        "CAA Record": ("OWASP A02:2025", "CWE-295"),
        "security.txt": ("OWASP A02:2025", "CWE-1059"),
    }

    if check_name in mapping:
        return list(mapping[check_name])

    return []
