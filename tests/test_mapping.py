from datetime import UTC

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


def test_offline_coverage_all_checks(monkeypatch):
    from wardlint.checks.cookies import scan_cookies
    from wardlint.checks.dns_trust import scan_dns_trust
    from wardlint.checks.header_values import scan_header_values
    from wardlint.checks.headers import scan_headers
    from wardlint.checks.html_audit import scan_html_audit
    from wardlint.checks.redirects import scan_redirects
    from wardlint.checks.tls import scan_ssl

    all_findings = []

    # 1. Headers (missing)
    all_findings.extend(scan_headers({}))

    # 2. Header values (weak / invalid)
    weak_headers = {
        'strict-transport-security': 'max-age=1000',
        'content-security-policy': "default-src 'unsafe-inline' *",
        'x-frame-options': 'INVALID',
        'referrer-policy': 'unsafe-url',
        'x-content-type-options': 'bad',
    }
    all_findings.extend(scan_header_values(weak_headers))

    # 3. TLS (Disabled)
    all_findings.extend(scan_ssl('http://example.com')['findings'])

    class MockSock:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass

    # SSL Expiry Expired
    monkeypatch.setattr('wardlint.checks.tls.socket.create_connection', lambda *a, **kw: MockSock())
    class MockSSLSockExpired:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def getpeercert(self):
            return {'notAfter': 'May 17 23:59:59 2020 GMT'}
    monkeypatch.setattr('wardlint.checks.tls.ssl.create_default_context', lambda: type('Ctx', (), {'wrap_socket': lambda *args, **kwargs: MockSSLSockExpired()}))
    expired_res = scan_ssl('https://example.com')
    all_findings.extend(expired_res['findings'])

    # SSL Expiry Expiring Soon
    class MockSSLSockExpiringSoon:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def getpeercert(self):
            from datetime import datetime, timedelta
            soon = datetime.now(UTC).replace(tzinfo=None) + timedelta(days=10)
            return {'notAfter': soon.strftime('%b %d %H:%M:%S %Y GMT')}
    monkeypatch.setattr('wardlint.checks.tls.ssl.create_default_context', lambda: type('Ctx', (), {'wrap_socket': lambda *args, **kwargs: MockSSLSockExpiringSoon()}))
    all_findings.extend(scan_ssl('https://example.com')['findings'])

    # SSL SSLError
    import ssl
    def mock_ssl_error(*a, **kw):
        raise ssl.SSLError("handshake failed")
    monkeypatch.setattr('wardlint.checks.tls.socket.create_connection', mock_ssl_error)
    all_findings.extend(scan_ssl('https://example.com')['findings'])

    # SSL Connection Error
    def mock_conn_error(*a, **kw):
        raise TimeoutError("timeout")
    monkeypatch.setattr('wardlint.checks.tls.socket.create_connection', mock_conn_error)
    all_findings.extend(scan_ssl('https://example.com')['findings'])

    # SSL Generic Error
    def mock_gen_error(*a, **kw):
        raise RuntimeError("error")
    monkeypatch.setattr('wardlint.checks.tls.socket.create_connection', mock_gen_error)
    all_findings.extend(scan_ssl('https://example.com')['findings'])

    # 4. Cookies (missing Secure, HttpOnly, SameSite)
    class MockCookie:
        def __init__(self):
            self.name = 'session'
            self.secure = False
            self.httponly = False
            self.has_nonstandard_attr = lambda x: False
            self._rest = {}
    class MockResp:
        def __init__(self):
            self.cookies = [MockCookie()]
    all_findings.extend(scan_cookies(MockResp()))

    # 5. Redirects (Disabled, Warning)
    all_findings.extend(scan_redirects({'target_url': 'http://example.com', 'final_url': 'http://example.com', 'redirect_count': 6}))

    # 6. HTML audit
    bad_html = b'<script src="http://external.com/s.js"></script><img src="http://insecure.com/img.png"><a href="http://ext.com" target="_blank">link</a><form action="http://insecure.com" method="POST"><input type="password" name="pw"></form>'
    all_findings.extend(scan_html_audit(bad_html, 'https://example.com'))

    # 7. DNS trust
    monkeypatch.setattr('wardlint.checks.dns_trust.validate_url', lambda url, allow_private=False: (True, url, ''))
    monkeypatch.setattr('wardlint.checks.dns_trust._resolve_dns', lambda domain, rdtype: [])
    monkeypatch.setattr('wardlint.checks.dns_trust._fetch_security_txt', lambda domain, allow_private=False: ("", 'Missing'))
    all_findings.extend(scan_dns_trust('https://example.com', allow_private=False))

    passing_statuses = {'Present', 'Info', 'Valid', 'Normal', 'No Cookies', 'Enabled', 'Yes', 'Unknown'}
    failing_check_names = set()
    for f in all_findings:
        status = f['status']
        check_name = f['check_name']
        if status not in passing_statuses:
            refs = get_references(check_name, status)
            assert len(refs) > 0, f"Unmapped failing finding: check_name='{check_name}', status='{status}'"
            failing_check_names.add(check_name)

    expected_failing_check_names = {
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
        "HTTPS Encryption",
        "SSL Certificate Expiry",
        "SSL Certificate Verification",
        "SSL Connection",
        "SSL Check",
        "Cookie 'session' - Secure Flag",
        "Cookie 'session' - HttpOnly Flag",
        "Cookie 'session' - SameSite Flag",
        "HTTP to HTTPS Upgrade",
        "Excessive Redirects",
        "Missing SRI Integrity",
        "Mixed Content",
        "Unsafe Target Blank",
        "Insecure Form Action",
        "SPF Record",
        "DMARC Record",
        "CAA Record",
        "security.txt",
    }
    assert expected_failing_check_names.issubset(failing_check_names), f"Missing coverage for: {expected_failing_check_names - failing_check_names}"

