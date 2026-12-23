import pytest
from wardlint.storage.sqlite import init_db
from wardlint.web.app import app

@pytest.fixture
def client(tmp_path, monkeypatch):
    db_path = tmp_path / 'test.db'
    monkeypatch.setattr('wardlint.storage.sqlite.DATABASE_PATH', str(db_path))
    app.config['TESTING'] = True
    init_db()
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