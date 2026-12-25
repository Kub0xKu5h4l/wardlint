from wardlint.checks.cookies import scan_cookies


class MockResponse:
    def __init__(self, cookies):
        self.cookies = cookies

class MockCookie:
    def __init__(self, name, secure, httponly, values):
        self.name = name
        self.secure = secure
        self.httponly = httponly
        self._rest = values

    def get_nonstandard_attr(self, name):
        return self._rest.get(name)

def test_scan_cookies():
    cookie = MockCookie('session', secure=False, httponly=False, values={})
    res = MockResponse([cookie])
    findings = scan_cookies(res)
    assert len(findings) == 3  # Secure, HttpOnly, SameSite missing
    for f in findings:
        assert f['status'] == 'Missing'
