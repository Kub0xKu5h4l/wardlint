import sys
import tempfile
import atexit
import os
import sys
import tempfile
import atexit
import os
import pytest
import socket
from pathlib import Path

_tmpdir = tempfile.mkdtemp()
atexit.register(lambda: __import__('shutil').rmtree(_tmpdir, ignore_errors=True))

_database_dir = os.path.join(_tmpdir, 'database')
_reports_dir = os.path.join(_tmpdir, 'generated_reports')
os.makedirs(_database_dir, exist_ok=True)
os.makedirs(_reports_dir, exist_ok=True)

_fake_config = type(sys)('config')
_fake_config.BASE_DIR = _tmpdir
_fake_config.DATABASE_DIR = _database_dir
_fake_config.DATABASE_PATH = os.path.join(_database_dir, 'securescan.db')
_fake_config.REPORTS_DIR = _reports_dir
_fake_config.SECRET_KEY = 'test-secret-key-change-in-production'
_fake_config.DEFAULT_TIMEOUT = 10
_fake_config.USER_AGENT = 'SecureScan Security Auditor/1.0 (+http://localhost:5000)'
sys.modules['config'] = _fake_config

_repo_root = Path(__file__).resolve().parents[1]
_real_db_path = _repo_root / 'database' / 'securescan.db'
_real_reports_dir = _repo_root / 'generated_reports'
_db_initial_state = (_real_db_path.exists(), _real_db_path.stat().st_size, _real_db_path.stat().st_mtime_ns) if _real_db_path.exists() else (False, None, None)
_reports_initial_files = set(f.name for f in _real_reports_dir.glob('*')) if _real_reports_dir.exists() else set()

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
    _reports_final_files = set(f.name for f in _real_reports_dir.glob('*')) if _real_reports_dir.exists() else set()
    assert _db_initial_state == _db_final_state, f'Real database was modified: {_db_initial_state} != {_db_final_state}'
    assert _reports_initial_files == _reports_final_files, 'Real generated_reports was modified'
