from wardlint.mapping import get_references


def test_mapping_missing_headers():
    assert get_references("Content-Security-Policy", "Missing") == ["OWASP A02:2025", "CWE-693"]
    assert get_references("Strict-Transport-Security", "Missing") == ["OWASP A02:2025", "CWE-319"]
    assert get_references("X-Frame-Options", "Missing") == ["OWASP A02:2025", "CWE-1021"]
    assert get_references("X-Content-Type-Options", "Missing") == ["OWASP A02:2025", "CWE-693"]
    assert get_references("Referrer-Policy", "Missing") == ["OWASP A02:2025", "CWE-200"]
    assert get_references("Permissions-Policy", "Missing") == ["OWASP A02:2025", "CWE-693"]


def test_mapping_weak_or_invalid_values():
    assert get_references("HSTS Configuration", "Weak") == ["OWASP A02:2025", "CWE-319"]
    assert get_references("CSP Security Directives", "Weak") == ["OWASP A02:2025", "CWE-693"]
    assert get_references("X-Frame-Options Value", "Invalid") == ["OWASP A02:2025", "CWE-1021"]
    assert get_references("Referrer-Policy Value", "Weak") == ["OWASP A02:2025", "CWE-200"]
    assert get_references("X-Content-Type-Options Value", "Invalid") == ["OWASP A02:2025", "CWE-693"]


def test_mapping_ssl_tls():
    assert get_references("HTTPS Encryption", "Disabled") == ["OWASP A04:2025", "CWE-319"]
    assert get_references("SSL Certificate Expiry", "Expired") == ["OWASP A04:2025", "CWE-295"]
    assert get_references("SSL Certificate Expiry", "Expiring Soon") == ["OWASP A04:2025", "CWE-295"]
    assert get_references("SSL Certificate Verification", "Invalid / Error") == ["OWASP A04:2025", "CWE-295"]
    assert get_references("SSL Connection", "Failed") == ["OWASP A04:2025", "CWE-319"]
    assert get_references("SSL Check", "Error") == ["OWASP A04:2025", "CWE-295"]


def test_mapping_cookies():
    assert get_references("Cookie 'session' - Secure Flag", "Missing") == ["OWASP A02:2025", "CWE-614"]
    assert get_references("Cookie 'token' - HttpOnly Flag", "Missing") == ["OWASP A02:2025", "CWE-1004"]
    assert get_references("Cookie 'id' - SameSite Flag", "Missing") == ["OWASP A02:2025", "CWE-1275"]


def test_mapping_redirects_and_html_dns():
    assert get_references("HTTP to HTTPS Upgrade", "Disabled") == ["OWASP A02:2025", "CWE-319"]
    assert get_references("Excessive Redirects", "Warning") == ["OWASP A02:2025", "CWE-693"]
    assert get_references("Missing SRI Integrity", "Missing") == ["OWASP A08:2025", "CWE-353"]
    assert get_references("Mixed Content", "Insecure") == ["OWASP A04:2025", "CWE-319"]
    assert get_references("Unsafe Target Blank", "Insecure") == ["OWASP A02:2025", "CWE-1022"]
    assert get_references("Insecure Form Action", "Insecure") == ["OWASP A04:2025", "CWE-319"]
    assert get_references("SPF Record", "Missing") == ["OWASP A02:2025", "CWE-290"]
    assert get_references("DMARC Record", "Missing") == ["OWASP A02:2025", "CWE-290"]
    assert get_references("CAA Record", "Missing") == ["OWASP A02:2025", "CWE-295"]
    assert get_references("security.txt", "Missing") == ["OWASP A02:2025", "CWE-1059"]


def test_mapping_passing_info():
    assert get_references("Content-Security-Policy", "Present") == []
    assert get_references("HTTPS Encryption", "Yes") == []
    assert get_references("SSL Certificate Validity", "Valid") == []
    assert get_references("Cookie 'session' - Secure Flag", "Present") == []
    assert get_references("Initial Response Cookies", "No Cookies") == []
    assert get_references("Redirect Chain Length", "Normal") == []
