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

def test_download_json_and_sarif_routes(client):
    from wardlint.storage.sqlite import get_db_connection
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute('''
        INSERT INTO scans (
            target_url, final_url, status_code, response_time,
            server_header, content_type, https_enabled, ssl_valid,
            score, risk_level, report_path
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', ('https://example.com', 'https://example.com/', 200, 0.1, 'Apache', 'text/html', 'Yes', 'Valid', 80, 'Low', ''))
    scan_id = cur.lastrowid
    cur.execute('''
        INSERT INTO findings (scan_id, category, check_name, status, severity, description, recommendation)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    ''', (scan_id, 'Headers', 'Content-Security-Policy', 'Missing', 'Medium', 'CSP missing', 'Add CSP'))
    conn.commit()
    conn.close()

    res_json = client.get(f'/download/json/{scan_id}')
    assert res_json.status_code == 200
    data = res_json.get_json()
    assert data['score'] == 80
    assert len(data['findings']) == 1
    assert 'OWASP' in str(data['findings'][0]['references']) or 'CWE-693' in str(data['findings'][0]['references'])

    res_sarif = client.get(f'/download/sarif/{scan_id}')
    assert res_sarif.status_code == 200
    assert b'2.1.0' in res_sarif.data
    assert b'CWE-693' in res_sarif.data or b'OWASP' in res_sarif.data
