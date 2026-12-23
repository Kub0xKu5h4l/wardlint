import sqlite3
import os
import config
DATABASE_PATH = config.DATABASE_PATH

def get_db_connection():
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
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
