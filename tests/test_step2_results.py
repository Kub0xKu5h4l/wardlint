import html
import sqlite3

import pytest

from wardlint.core.config import load_config
from wardlint.remediation import get_fix
from wardlint.storage.sqlite import init_db
from wardlint.web.app import create_app


@pytest.fixture
def client(tmp_path, monkeypatch):
    db_path = str(tmp_path / 'test.db')
    reports_dir = str(tmp_path / 'test_reports')
    monkeypatch.setenv('WARDLINT_DATABASE_PATH', db_path)
    monkeypatch.setenv('WARDLINT_REPORTS_DIR', reports_dir)
    app = create_app({
        'TESTING': True,
        'DATABASE_PATH': db_path,
        'REPORTS_DIR': reports_dir
    })
    init_db(db_path)
    with app.test_client() as client:
        yield client


def test_step2_results_page_and_history(client):
    db_path = load_config()['DATABASE_PATH']
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO scans (
                target_url, final_url, status_code, response_time,
                server_header, content_type, https_enabled, ssl_valid,
                score, risk_level, report_path
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', ('https://example.com', 'https://example.com', 200, 0.1, 'nginx', 'text/html', 'Yes', 'Valid', 50, 'Medium Risk', ''))
        scan_id = cursor.lastrowid

        # 1. Failing finding: Content-Security-Policy Missing (should show refs & snippets)
        cursor.execute('''
            INSERT INTO findings (
                scan_id, category, check_name, status, severity, description, recommendation
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (scan_id, 'Security Headers', 'Content-Security-Policy', 'Missing', 'High', 'CSP missing', 'Add CSP'))

        # 2. Passing finding: X-Frame-Options Present (should show NO refs and NO pre)
        cursor.execute('''
            INSERT INTO findings (
                scan_id, category, check_name, status, severity, description, recommendation
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (scan_id, 'Security Headers', 'X-Frame-Options', 'Present', 'Info', 'Header present', 'Set'))

        # 3. Failing DNS finding: CAA Record Missing (should show guidance from get_fix)
        cursor.execute('''
            INSERT INTO findings (
                scan_id, category, check_name, status, severity, description, recommendation
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (scan_id, 'DNS Trust', 'CAA Record', 'Missing', 'Low', 'CAA missing', 'Configure CAA'))

        # 4. Check name containing <script> (should be escaped)
        cursor.execute('''
            INSERT INTO findings (
                scan_id, category, check_name, status, severity, description, recommendation
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (scan_id, 'Security Headers', '<script>alert(1)</script>', 'Missing', 'High', 'Bad name', 'Fix name'))

        conn.commit()

    # Test result view (/result/<scan_id>)
    res = client.get(f'/result/{scan_id}')
    assert res.status_code == 200
    page_html = res.data.decode('utf-8')

    # Check references appear for failing finding
    assert 'OWASP A02:2025' in page_html
    assert 'CWE-693' in page_html

    # Check snippets appear (<pre> blocks and server headings)
    assert '<pre' in page_html
    assert 'Nginx' in page_html
    assert 'add_header Content-Security-Policy' in page_html

    # Check every value from get_fix('CAA Record', 'Missing') appears (escaped)
    caa_fix = get_fix('CAA Record', 'Missing')
    for val in caa_fix.values():
        assert html.escape(val) in page_html or val in page_html

    # Check <script> is escaped
    assert '&lt;script&gt;alert(1)&lt;/script&gt;' in page_html
    assert '<script>alert(1)</script>' not in page_html

    # Test reports history view (/reports) works and links to result
    res_reports = client.get('/reports')
    assert res_reports.status_code == 200
    assert 'https://example.com' in res_reports.data.decode('utf-8')


def test_passing_finding_no_pre_no_cwe(client):
    db_path = load_config()['DATABASE_PATH']
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO scans (
                target_url, final_url, status_code, response_time,
                server_header, content_type, https_enabled, ssl_valid,
                score, risk_level, report_path
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', ('https://example.com', 'https://example.com', 200, 0.1, 'nginx', 'text/html', 'Yes', 'Valid', 100, 'Low Risk', ''))
        scan_id = cursor.lastrowid

        cursor.execute('''
            INSERT INTO findings (
                scan_id, category, check_name, status, severity, description, recommendation
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (scan_id, 'Security Headers', 'X-Frame-Options', 'Present', 'Info', 'Header present', 'Set'))

        conn.commit()

    res = client.get(f'/result/{scan_id}')
    assert res.status_code == 200
    page_html = res.data.decode('utf-8')
    assert '<pre' not in page_html
    assert 'CWE-' not in page_html
