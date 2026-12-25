from wardlint.checks.dns_trust import scan_dns_trust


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
