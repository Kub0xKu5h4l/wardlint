import pytest
from scanners.url_validator import validate_url

def test_validate_url_public(monkeypatch):
    monkeypatch.setattr('socket.gethostbyname', lambda host: '93.184.216.34')
    valid, url, err = validate_url('https://example.com')
    assert valid is True
    assert url == 'https://example.com'
    assert err == ''

def test_validate_url_loopback(monkeypatch):
    valid, url, err = validate_url('http://localhost')
    assert valid is False
    assert 'localhost' in err
