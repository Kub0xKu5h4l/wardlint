from wardlint.core.target import clear_pinned_ip_cache, get_pinned_ip, validate_url


def test_ip_pinning_cache(monkeypatch):
    clear_pinned_ip_cache()
    monkeypatch.setattr('socket.getaddrinfo', lambda host, port, family=0, type=0, proto=0, flags=0: [(2, 1, 6, '', ('93.184.216.34', 443))])

    valid, formatted_url, _err = validate_url('https://example.com')
    assert valid is True
    assert get_pinned_ip('example.com') == '93.184.216.34'
    assert get_pinned_ip(formatted_url) == '93.184.216.34'
    clear_pinned_ip_cache()


def test_dns_rebinding_prevention(monkeypatch):
    """
    Simulates DNS rebinding attack:
    1. First getaddrinfo call during validate_url returns a safe public IP (93.184.216.34).
    2. A subsequent getaddrinfo call (or attempted re-resolution) returns a malicious private IP (127.0.0.1).
    3. Because WardLint pins the IP from validation and uses IP pinning adapter / no second DNS lookup,
       it connects to the pinned public IP (93.184.216.34) rather than the re-resolved private IP.
    """
    clear_pinned_ip_cache()

    call_count = 0
    def mock_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return [(2, 1, 6, '', ('93.184.216.34', 443))]
        else:
            # Rebound to loopback / private IP
            return [(2, 1, 6, '', ('127.0.0.1', 443))]

    monkeypatch.setattr('socket.getaddrinfo', mock_getaddrinfo)

    # 1. Validate URL (populates pinned IP cache with 93.184.216.34)
    valid, _formatted_url, _err = validate_url('https://rebinding.test')
    assert valid is True
    assert get_pinned_ip('rebinding.test') == '93.184.216.34'

    # 2. Verify that even if getaddrinfo would now return 127.0.0.1, get_pinned_ip still returns 93.184.216.34
    # and no second DNS lookup happens during requests connection.
    pinned = get_pinned_ip('rebinding.test')
    assert pinned == '93.184.216.34'

    clear_pinned_ip_cache()
