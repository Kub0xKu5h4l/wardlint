import pytest

from wardlint.checks.dns_trust import _resolve_dns, scan_dns_trust


@pytest.fixture(autouse=True)
def mock_validate_url(monkeypatch):
    monkeypatch.setattr('wardlint.checks.dns_trust.validate_url', lambda url, allow_private=False: (True, url, ''))


def test_dns_trust_pass_cases(monkeypatch):
    def mock_resolve(domain, rdtype):
        if rdtype == 'TXT':
            if 'dmarc' in domain.lower():
                return ['v=DMARC1; p=reject;']
            elif 'example.com' in domain.lower():
                return ['v=spf1 include:_spf.example.com ~all']
        elif rdtype == 'CAA':
            return ['0 issue "letsencrypt.org"']
        return []

    monkeypatch.setattr('wardlint.checks.dns_trust._resolve_dns', mock_resolve)
    monkeypatch.setattr('wardlint.checks.dns_trust._fetch_security_txt', lambda domain, allow_private=False: ("Contact: mailto:security@example.com", 'Present'))

    findings = scan_dns_trust('https://example.com', allow_private=False)
    check_names = {f['check_name'] for f in findings}
    assert 'SPF Record' in check_names
    assert 'DMARC Record' in check_names
    assert 'CAA Record' in check_names
    assert 'security.txt' in check_names

    for f in findings:
        assert f['status'] in ('Present', 'Info')


def test_dns_trust_missing_cases(monkeypatch):
    monkeypatch.setattr('wardlint.checks.dns_trust._resolve_dns', lambda domain, rdtype: [])
    monkeypatch.setattr('wardlint.checks.dns_trust._fetch_security_txt', lambda domain, allow_private=False: ("", 'Missing'))

    findings = scan_dns_trust('https://example.com', allow_private=False)
    statuses = {f['check_name']: f['status'] for f in findings}
    assert statuses.get('SPF Record') == 'Missing'
    assert statuses.get('DMARC Record') == 'Missing'
    assert statuses.get('CAA Record') == 'Missing'
    assert statuses.get('security.txt') == 'Missing'


def test_dns_trust_lookup_error_gives_info(monkeypatch):
    def mock_error(domain, rdtype):
        raise TimeoutError("DNS timed out")

    monkeypatch.setattr('wardlint.checks.dns_trust._resolve_dns', mock_error)
    monkeypatch.setattr('wardlint.checks.dns_trust._fetch_security_txt', lambda domain, allow_private=False: ("", 'Info'))

    findings = scan_dns_trust('https://example.com', allow_private=False)
    for f in findings:
        if f['check_name'] in ('SPF Record', 'DMARC Record', 'CAA Record'):
            assert f['status'] == 'Info'


def test_dns_trust_local_mode_or_ip(monkeypatch):
    findings_ip = scan_dns_trust('https://127.0.0.1', allow_private=True)
    assert len(findings_ip) == 1
    assert findings_ip[0]['check_name'] == 'DNS Trust & security.txt'
    assert findings_ip[0]['status'] == 'Info'

    findings_local = scan_dns_trust('http://localhost', allow_private=True)
    assert len(findings_local) == 1
    assert findings_local[0]['status'] == 'Info'


def test_resolve_dns_no_answer_nxdomain(monkeypatch):
    import dns.resolver

    class MockResolver:
        def __init__(self, exc):
            self.exc = exc
        def resolve(self, qname, rdtype):
            raise self.exc

    monkeypatch.setattr('dns.resolver.Resolver', lambda: MockResolver(dns.resolver.NoAnswer()))
    assert _resolve_dns('example.com', 'TXT') == []

    monkeypatch.setattr('dns.resolver.Resolver', lambda: MockResolver(dns.resolver.NXDOMAIN()))
    assert _resolve_dns('example.com', 'TXT') == []


def test_dmarc_partial_timeout_gives_info(monkeypatch):
    call_count = 0
    def mock_resolve(domain, rdtype):
        nonlocal call_count
        if 'dmarc' in domain.lower():
            call_count += 1
            if call_count == 1:
                raise TimeoutError("timeout")
            return []
        return []

    monkeypatch.setattr('wardlint.checks.dns_trust._resolve_dns', mock_resolve)
    monkeypatch.setattr('wardlint.checks.dns_trust._fetch_security_txt', lambda domain, allow_private=False: ("", 'Missing'))

    findings = scan_dns_trust('https://www.example.com', allow_private=False)
    dmarc_f = next(f for f in findings if f['check_name'] == 'DMARC Record')
    assert dmarc_f['status'] == 'Info'


def test_security_txt_connection_error_gives_info(monkeypatch):
    import requests

    def mock_get(*args, **kwargs):
        raise requests.exceptions.ConnectionError("offline")

    monkeypatch.setattr('requests.Session.get', lambda self, url, **kwargs: mock_get(url, **kwargs))
    monkeypatch.setattr('wardlint.checks.dns_trust._resolve_dns', lambda domain, rdtype: [])

    findings = scan_dns_trust('https://example.com', allow_private=False)
    sec_f = next(f for f in findings if f['check_name'] == 'security.txt')
    assert sec_f['status'] == 'Info'


def test_security_txt_404_missing_only_well_known(monkeypatch):
    class MockResponse:
        def __init__(self):
            self.status_code = 404
            self.headers = {'Content-Type': 'text/plain'}
            self.is_redirect = False
        def close(self):
            pass

    requested_urls = []
    def mock_get(url, **kwargs):
        requested_urls.append(url)
        return MockResponse()

    monkeypatch.setattr('requests.Session.get', lambda self, url, **kwargs: mock_get(url, **kwargs))
    monkeypatch.setattr('wardlint.checks.dns_trust._resolve_dns', lambda domain, rdtype: [])

    findings = scan_dns_trust('https://example.com', allow_private=False)
    sec_f = next(f for f in findings if f['check_name'] == 'security.txt')
    assert sec_f['status'] == 'Missing'
    assert len(requested_urls) == 1
    assert requested_urls[0].endswith('/.well-known/security.txt')


def test_security_txt_redirect_rejected_no_second_request(monkeypatch):
    class MockRedirectResponse:
        def __init__(self):
            self.status_code = 302
            self.headers = {'Location': 'http://127.0.0.1/sec.txt'}
            self.is_redirect = True
        def close(self):
            pass

    requested_urls = []
    def mock_get(url, **kwargs):
        requested_urls.append(url)
        return MockRedirectResponse()

    monkeypatch.setattr('requests.Session.get', lambda self, url, **kwargs: mock_get(url, **kwargs))
    monkeypatch.setattr('wardlint.checks.dns_trust._resolve_dns', lambda domain, rdtype: [])

    findings = scan_dns_trust('https://example.com', allow_private=False)
    sec_f = next(f for f in findings if f['check_name'] == 'security.txt')
    assert sec_f['status'] == 'Info'
    assert len(requested_urls) == 1


def test_security_txt_success_no_verify_false(monkeypatch):
    get_calls = []
    class MockSuccessResponse:
        def __init__(self):
            self.status_code = 200
            self.headers = {'Content-Type': 'text/plain'}
            self.is_redirect = False
        def iter_content(self, chunk_size):
            yield b"Contact: mailto:security@example.com"
        def close(self):
            pass

    def mock_get(url, **kwargs):
        get_calls.append(kwargs)
        return MockSuccessResponse()

    monkeypatch.setattr('requests.Session.get', lambda self, url, **kwargs: mock_get(url, **kwargs))
    monkeypatch.setattr('wardlint.checks.dns_trust._resolve_dns', lambda domain, rdtype: [])

    findings = scan_dns_trust('https://example.com', allow_private=False)
    sec_f = next(f for f in findings if f['check_name'] == 'security.txt')
    assert sec_f['status'] == 'Present'
    for call in get_calls:
        assert call.get('verify', True) is not False
