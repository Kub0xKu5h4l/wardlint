import os

from wardlint.core.config import load_config
from wardlint.storage.sqlite import get_db_connection
from wardlint.web.app import create_app


def test_load_config_defaults(monkeypatch):
    for key in list(os.environ.keys()):
        if key.startswith('WARDLINT_'):
            monkeypatch.delenv(key, raising=False)
    cfg = load_config()
    assert cfg['DATABASE_PATH'].endswith(os.path.join('database', 'securescan.db'))
    assert cfg['REPORTS_DIR'].endswith('generated_reports')
    assert cfg['DEFAULT_TIMEOUT'] == 10
    assert cfg['USER_AGENT'].startswith('WardLint Security Auditor')

def test_load_config_env_overrides(monkeypatch, tmp_path):
    custom_db = str(tmp_path / 'custom.db')
    custom_rep = str(tmp_path / 'custom_rep')
    monkeypatch.setenv('WARDLINT_DATABASE_PATH', custom_db)
    monkeypatch.setenv('WARDLINT_REPORTS_DIR', custom_rep)
    monkeypatch.setenv('WARDLINT_SECRET_KEY', 'my-secret')
    monkeypatch.setenv('WARDLINT_DEBUG', '1')
    monkeypatch.setenv('WARDLINT_DEFAULT_TIMEOUT', '15')

    cfg = load_config()
    assert cfg['DATABASE_PATH'] == custom_db
    assert cfg['REPORTS_DIR'] == custom_rep
    assert cfg['SECRET_KEY'] == 'my-secret'
    assert cfg['DEBUG'] is True
    assert cfg['DEFAULT_TIMEOUT'] == 15

def test_create_app_tables_exist(tmp_path, monkeypatch):
    db_path = str(tmp_path / 'app_test.db')
    reports_dir = str(tmp_path / 'app_reports')
    app = create_app({
        'DATABASE_PATH': db_path,
        'REPORTS_DIR': reports_dir,
        'SECRET_KEY': 'test-key'
    })
    app.config['TESTING'] = True
    conn = get_db_connection(db_path)
    cur = conn.cursor()
    cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
    tables = {row[0] for row in cur.fetchall()}
    conn.close()
    assert 'scans' in tables
    assert 'findings' in tables

def test_load_config_non_editable_fallback(monkeypatch, tmp_path):
    for key in list(os.environ.keys()):
        if key.startswith('WARDLINT_'):
            monkeypatch.delenv(key, raising=False)
    # Simulate non-editable install by placing module path inside site-packages
    fake_file = tmp_path / "site-packages" / "wardlint" / "core" / "config.py"
    fake_file.parent.mkdir(parents=True, exist_ok=True)
    fake_file.write_text("# fake")

    monkeypatch.setattr('wardlint.core.config.__file__', str(fake_file))
    cfg = load_config()
    assert ".wardlint" in cfg['DATABASE_PATH']
    assert ".wardlint" in cfg['REPORTS_DIR']


