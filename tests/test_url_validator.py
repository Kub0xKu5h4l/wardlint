from wardlint.core.target import validate_url


def test_validate_url_public(monkeypatch):
    monkeypatch.setattr('socket.getaddrinfo', lambda host, port, family=0, type=0, proto=0, flags=0: [(2, 1, 6, '', ('93.184.216.34', 443))])
    valid, url, err = validate_url('https://example.com')
    assert valid is True
    assert url == 'https://example.com'
    assert err == ''

def test_validate_url_loopback():
    valid, _url, err = validate_url('http://localhost')
    assert valid is False
    assert 'localhost' in err

def test_validate_url_ipv6_loopback():
    valid, _url, err = validate_url('http://[::1]')
    assert valid is False
    assert 'private' in err.lower() or 'loopback' in err.lower() or 'prohibited' in err.lower()

def test_validate_url_ipv4_mapped_ipv6():
    valid, _url, _err = validate_url('http://[::ffff:127.0.0.1]')
    assert valid is False

def test_validate_url_decimal_hex_ips():
    # 127.0.0.1 as decimal integer 2130706433 or hex
    valid, _url, _err = validate_url('http://2130706433')
    assert valid is False

def test_validate_url_userinfo_trick():
    valid, _url, _err = validate_url('http://user:pass@127.0.0.1/')
    assert valid is False

def test_validate_url_fqdn_trailing_dot():
    valid, _url, _err = validate_url('http://localhost.')
    assert valid is False

def test_validate_url_multi_address_dns_private(monkeypatch):
    # socket.getaddrinfo returning both a public and a private IP
    monkeypatch.setattr('socket.getaddrinfo', lambda host, port, family=0, type=0, proto=0, flags=0: [
        (2, 1, 6, '', ('93.184.216.34', 443)),
        (2, 1, 6, '', ('127.0.0.1', 443))
    ])
    valid, _url, err = validate_url('https://mixed-dns.com')
    assert valid is False
    assert 'private' in err.lower() or 'prohibited' in err.lower()

def test_validate_url_allow_private_mode(monkeypatch):
    monkeypatch.setattr('socket.getaddrinfo', lambda host, port, family=0, type=0, proto=0, flags=0: [(2, 1, 6, '', ('127.0.0.1', 80))])

    targets = ['http://localhost', 'http://127.0.0.1:5000', 'http://[::1]:8000', 'http://myservice']
    for t in targets:
        valid, _, _ = validate_url(t, allow_private=True)
        assert valid is True, f"Expected {t} to be accepted with allow_private=True"

    for t in targets:
        valid, _, _ = validate_url(t, allow_private=False)
        assert valid is False, f"Expected {t} to be rejected with allow_private=False"


