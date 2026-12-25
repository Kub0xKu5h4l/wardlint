import pytest

from wardlint.storage.sqlite import init_db
from wardlint.web.app import create_app


@pytest.fixture
def client(tmp_path, monkeypatch):
    db_path = tmp_path / 'test.db'
    monkeypatch.setenv('WARDLINT_DATABASE_PATH', str(db_path))
    app = create_app({'TESTING': True, 'DATABASE_PATH': str(db_path)})
    init_db(str(db_path))
    with app.test_client() as client:
        yield client

def test_index_route(client):
    res = client.get('/')
    assert res.status_code == 200

def test_about_route(client):
    res = client.get('/about')
    assert res.status_code == 200

def test_reports_route(client):
    res = client.get('/reports')
    assert res.status_code == 200

def test_web_app_rejects_localhost_even_with_env_private(client, monkeypatch):
    monkeypatch.setenv('WARDLINT_ALLOW_PRIVATE', '1')
    res = client.post('/scan', data={'url': 'http://localhost'}, follow_redirects=True)
    assert res.status_code == 200
    assert b"prohibited" in res.data or b"localhost" in res.data

