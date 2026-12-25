import os
import sqlite3

from wardlint.core.config import load_config


def get_db_connection(db_path=None):
    if db_path is None:
        try:
            from flask import current_app
            if current_app and 'DATABASE_PATH' in current_app.config:
                db_path = current_app.config['DATABASE_PATH']
        except RuntimeError:
            pass
    if db_path is None:
        cfg = load_config()
        db_path = cfg['DATABASE_PATH']
    print("CONNECTING TO DB PATH:", db_path)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn

def init_db(db_path=None):
    if db_path is None:
        try:
            from flask import current_app
            if current_app and 'DATABASE_PATH' in current_app.config:
                db_path = current_app.config['DATABASE_PATH']
        except RuntimeError:
            pass
    if db_path is None:
        cfg = load_config()
        db_path = cfg['DATABASE_PATH']
    dirname = os.path.dirname(db_path)
    if dirname:
        os.makedirs(dirname, exist_ok=True)
    conn = get_db_connection(db_path)
    cursor = conn.cursor()

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_url TEXT NOT NULL,
            final_url TEXT,
            status_code INTEGER,
            response_time REAL,
            server_header TEXT,
            content_type TEXT,
            https_enabled TEXT,
            ssl_valid TEXT,
            score INTEGER,
            risk_level TEXT,
            report_path TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER,
            category TEXT,
            check_name TEXT,
            status TEXT,
            severity TEXT,
            description TEXT,
            recommendation TEXT,
            FOREIGN KEY(scan_id) REFERENCES scans(id)
        );
    ''')

    conn.commit()
    conn.close()
