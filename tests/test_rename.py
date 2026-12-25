import os

from wardlint.core.config import load_config
from wardlint.reporting.pdf import generate_pdf_report
from wardlint.storage.sqlite import init_db
from wardlint.web.app import create_app


def test_rename_config_user_agent(monkeypatch):
    for key in list(os.environ.keys()):
        if key.startswith('WARDLINT_'):
            monkeypatch.delenv(key, raising=False)
    cfg = load_config()
    assert cfg['USER_AGENT'].startswith('WardLint Security Auditor')
    assert 'SecureScan' not in cfg['USER_AGENT']


def test_rename_web_ui_and_pdf(tmp_path, monkeypatch):
    db_path = str(tmp_path / 'rename_test.db')
    reports_dir = str(tmp_path / 'rename_reports')
    monkeypatch.setenv('WARDLINT_DATABASE_PATH', db_path)
    monkeypatch.setenv('WARDLINT_REPORTS_DIR', reports_dir)
    app = create_app({
        'DATABASE_PATH': db_path,
        'REPORTS_DIR': reports_dir,
        'SECRET_KEY': 'test-key',
        'DEBUG': True
    })
    init_db(db_path)
    app.config['TESTING'] = True
    client = app.test_client()

    # Check index
    res = client.get('/')
    assert res.status_code == 200
    html = res.get_data(as_text=True)
    assert 'WardLint' in html
    assert 'SecureScan' not in html

    # Check about
    res = client.get('/about')
    assert res.status_code == 200
    html = res.get_data(as_text=True)
    assert 'WardLint' in html
    assert 'SecureScan' not in html

    # Check reports
    res = client.get('/reports')
    assert res.status_code == 200
    html = res.get_data(as_text=True)
    assert 'WardLint' in html
    assert 'SecureScan' not in html

    # Check PDF generation and filename
    scan_data = {
        'id': 999,
        'target_url': 'https://example.com',
        'final_url': 'https://example.com',
        'status_code': 200,
        'response_time': 0.15,
        'server_header': 'nginx',
        'content_type': 'text/html',
        'https_enabled': 'Yes',
        'ssl_valid': 'Yes',
        'score': 90,
        'risk_level': 'Low Risk',
        'created_at': '2026-12-26 12:00:00'
    }
    findings = [
        {
            'category': 'Headers',
            'check_name': 'Content-Security-Policy',
            'status': 'Fail',
            'severity': 'Medium',
            'recommendation': 'Configure CSP header.'
        }
    ]
    pdf_path = generate_pdf_report(scan_data, findings)
    assert os.path.basename(pdf_path) == 'wardlint_report_999.pdf'
    assert os.path.exists(pdf_path)


def test_navbar_icon_no_arrow(tmp_path, monkeypatch):
    db_path = str(tmp_path / 'icon_test.db')
    monkeypatch.setenv('WARDLINT_DATABASE_PATH', db_path)
    app = create_app({
        'DATABASE_PATH': db_path,
        'SECRET_KEY': 'test-key'
    })
    init_db(db_path)
    app.config['TESTING'] = True
    client = app.test_client()
    res = client.get('/')
    assert res.status_code == 200
    html = res.get_data(as_text=True)
    assert 'fa-solid =>' not in html
    assert 'fa-solid fa-shield-halved' in html

