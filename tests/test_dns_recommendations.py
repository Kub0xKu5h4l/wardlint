import pytest

from wardlint.checks.dns_trust import scan_dns_trust


@pytest.fixture(autouse=True)
def mock_validate_url(monkeypatch):
    monkeypatch.setattr('wardlint.checks.dns_trust.validate_url', lambda url, allow_private=False: (True, url, ''))


def test_dns_passing_recommendations_no_configure_or_publish(monkeypatch):
    def mock_resolve(domain, rdtype):
        if rdtype == 'TXT':
            if 'dmarc' in domain.lower():
                return ['v=DMARC1; p=reject;']
            return ['v=spf1 include:_spf.example.com ~all']
        elif rdtype == 'CAA':
            return ['0 issue "letsencrypt.org"']
        return []

    monkeypatch.setattr('wardlint.checks.dns_trust._resolve_dns', mock_resolve)
    monkeypatch.setattr('wardlint.checks.dns_trust._fetch_security_txt', lambda domain, allow_private=False: ("Contact: mailto:security@example.com", 'Present'))

    findings = scan_dns_trust('https://example.com', allow_private=False)
    for f in findings:
        if f['status'] == 'Present':
            rec = f['recommendation'].lower()
            assert 'configure' not in rec
            assert 'publish' not in rec


def test_dns_missing_recommendations_keep_text(monkeypatch):
    monkeypatch.setattr('wardlint.checks.dns_trust._resolve_dns', lambda domain, rdtype: [])
    monkeypatch.setattr('wardlint.checks.dns_trust._fetch_security_txt', lambda domain, allow_private=False: ("", 'Missing'))

    findings = scan_dns_trust('https://example.com', allow_private=False)
    recs = {f['check_name']: f['recommendation'] for f in findings}

    assert 'Configure' in recs.get('SPF Record', '')
    assert 'Configure' in recs.get('DMARC Record', '')
    assert 'Configure' in recs.get('CAA Record', '')
    assert 'Publish' in recs.get('security.txt', '')
