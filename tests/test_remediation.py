from wardlint.remediation import get_fix


def test_get_fix_passing_returns_none():
    assert get_fix("Content-Security-Policy", "Present") is None
    assert get_fix("HTTPS Encryption", "Yes") is None
    assert get_fix("Cookie 'session' - Secure Flag", "Present") is None


def test_get_fix_headers_have_server_keys():
    header_checks = [
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy",
        "HSTS Configuration",
        "CSP Security Directives",
        "X-Frame-Options Value",
        "Referrer-Policy Value",
        "X-Content-Type-Options Value",
    ]
    for check in header_checks:
        fix = get_fix(check, "Missing")
        assert isinstance(fix, dict)
        assert set(fix.keys()) == {"nginx", "apache", "flask", "express"}
        for snippet in fix.values():
            assert isinstance(snippet, str)
            assert len(snippet) > 0


def test_get_fix_cookies_have_server_keys():
    cookie_checks = [
        "Cookie 'session' - Secure Flag",
        "Cookie 'session' - HttpOnly Flag",
        "Cookie 'session' - SameSite Flag",
    ]
    for check in cookie_checks:
        fix = get_fix(check, "Missing")
        assert isinstance(fix, dict)
        assert set(fix.keys()) == {"nginx", "apache", "flask", "express"}
        for snippet in fix.values():
            assert isinstance(snippet, str)
            # Never insert cookie name
            assert "session" not in snippet


def test_cookie_nginx_apache_non_comment_line():
    fix = get_fix("Cookie 'session' - Secure Flag", "Missing")
    for server in ("nginx", "apache"):
        lines = fix[server].splitlines()
        non_comment_lines = [l for l in lines if not l.strip().startswith("#")]
        assert len(non_comment_lines) > 0


def test_get_fix_guidance_keys():
    guidance_checks = [
        ("HTTPS Encryption", "Disabled"),
        ("SSL Certificate Expiry", "Expired"),
        ("SSL Certificate Verification", "Invalid / Error"),
        ("SSL Connection", "Failed"),
        ("SSL Check", "Error"),
        ("HTTP to HTTPS Upgrade", "Disabled"),
        ("Excessive Redirects", "Warning"),
        ("Missing SRI Integrity", "Missing"),
        ("Mixed Content", "Insecure"),
        ("Unsafe Target Blank", "Insecure"),
        ("Insecure Form Action", "Insecure"),
        ("SPF Record", "Missing"),
        ("DMARC Record", "Missing"),
        ("CAA Record", "Missing"),
        ("security.txt", "Missing"),
    ]
    for check, status in guidance_checks:
        fix = get_fix(check, status)
        assert isinstance(fix, dict)
        assert set(fix.keys()) == {"guidance"}
        assert isinstance(fix["guidance"], str)
        assert len(fix["guidance"]) > 0


def test_csp_has_testing_note_and_no_hash_in_value():
    fix = get_fix("Content-Security-Policy", "Missing")
    for snippet in fix.values():
        assert "starting policy" in snippet.lower() or "test before deploying" in snippet.lower()
        # Ensure # is only at the start of a comment line, not in header value
        for line in snippet.splitlines():
            if "#" in line:
                assert line.strip().startswith("#")


def test_hsts_no_preload():
    fix = get_fix("Strict-Transport-Security", "Missing")
    for snippet in fix.values():
        assert "preload" not in snippet.lower()
        assert "includesubdomains" in snippet.lower()
