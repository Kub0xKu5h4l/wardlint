from wardlint.storage.sqlite import get_db_connection, init_db


def test_init_db(tmp_path, monkeypatch):
    db_path = tmp_path / 'test.db'
    monkeypatch.setenv('WARDLINT_DATABASE_PATH', str(db_path))
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
    tables = {row[0] for row in cursor.fetchall()}
    assert 'scans' in tables
    assert 'findings' in tables
    conn.close()
