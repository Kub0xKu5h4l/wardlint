import socket
from pathlib import Path

import pytest

_repo_root = Path(__file__).resolve().parents[1]
_real_db_path = _repo_root / 'database' / 'securescan.db'
_real_reports_dir = _repo_root / 'generated_reports'
_db_initial_state = (_real_db_path.exists(), _real_db_path.stat().st_size, _real_db_path.stat().st_mtime_ns) if _real_db_path.exists() else (False, None, None)
_reports_initial_files = {f.name for f in _real_reports_dir.glob('*')} if _real_reports_dir.exists() else set()

@pytest.fixture(autouse=True)
def setup_test_env(tmp_path, monkeypatch):
    db_path = str(tmp_path / 'database' / 'securescan.db')
    reports_dir = str(tmp_path / 'generated_reports')
    monkeypatch.setenv('WARDLINT_DATABASE_PATH', db_path)
    monkeypatch.setenv('WARDLINT_REPORTS_DIR', reports_dir)
    monkeypatch.setenv('WARDLINT_SECRET_KEY', 'test-secret-key')

@pytest.fixture(autouse=True)
def stub_scan_dns_trust(monkeypatch):
    monkeypatch.setattr('wardlint.core.engine.scan_dns_trust', lambda url, allow_private=False: [])

@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Block real network requests in tests; url_validator DNS patches still work via gethostbyname mock."""
    import requests
    def blocked_get(*args, **kwargs):
        raise RuntimeError('Network access blocked in tests')
    monkeypatch.setattr(requests, 'get', blocked_get)

    def blocked_create_connection(*args, **kwargs):
        raise RuntimeError('Network access blocked in tests')
    monkeypatch.setattr(socket, 'create_connection', blocked_create_connection)

    def blocked_socket_connect(self, *args, **kwargs):
        raise RuntimeError('Network access blocked in tests')
    monkeypatch.setattr(socket.socket, 'connect', blocked_socket_connect)

@pytest.fixture(scope='session', autouse=True)
def session_guard():
    yield
    _db_final_state = (_real_db_path.exists(), _real_db_path.stat().st_size, _real_db_path.stat().st_mtime_ns) if _real_db_path.exists() else (False, None, None)
    _reports_final_files = {f.name for f in _real_reports_dir.glob('*')} if _real_reports_dir.exists() else set()
    assert _db_initial_state == _db_final_state, f'Real database was modified: {_db_initial_state} != {_db_final_state}'
    assert _reports_initial_files == _reports_final_files, 'Real generated_reports was modified'
