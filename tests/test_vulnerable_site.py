import importlib.util
import pathlib

import pytest

app_path = pathlib.Path(__file__).parent.parent / "examples" / "vulnerable-site" / "app.py"
spec = importlib.util.spec_from_file_location("vulnerable_app", str(app_path))
vulnerable_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vulnerable_mod)
app = vulnerable_mod.app

@pytest.fixture
def client():
    app.config['TESTING'] = True
    with app.test_client() as client:
        yield client

def test_vulnerable_site_app_response(client):
    res = client.get('/')
    assert res.status_code == 200
    cookie = res.headers.get('Set-Cookie', '')
    assert 'session_id=12345' in cookie
    assert 'Content-Security-Policy' not in res.headers
    assert 'Strict-Transport-Security' not in res.headers
    assert 'X-Frame-Options' not in res.headers
