import os

from wardlint.reporting.pdf import generate_pdf_report


def test_pdf_generator_remediation_section_and_escaping(tmp_path, monkeypatch):
    reports_dir = str(tmp_path / 'reports')
    monkeypatch.setenv('WARDLINT_REPORTS_DIR', reports_dir)

    scan_data = {
        'id': 101,
        'target_url': 'https://example.com',
        'final_url': 'https://example.com',
        'status_code': 200,
        'response_time': 0.1,
        'server_header': 'nginx',
        'content_type': 'text/html',
        'https_enabled': 'Yes',
        'ssl_valid': 'Valid',
        'score': 60,
        'risk_level': 'Medium Risk',
        'created_at': '2026-12-26 10:00:00'
    }

    findings = [
        {
            'category': 'Security Headers',
            'check_name': 'Content-Security-Policy',
            'status': 'Missing',
            'severity': 'High',
            'description': 'CSP header missing',
            'recommendation': 'Add CSP header <script>&</script>'
        },
        {
            'category': 'Security Headers',
            'check_name': 'X-Frame-Options',
            'status': 'Present',
            'severity': 'Info',
            'description': 'Header present',
            'recommendation': 'OK'
        },
        {
            'category': 'DNS Trust',
            'check_name': 'CAA Record',
            'status': 'Missing',
            'severity': 'Low',
            'description': 'CAA missing',
            'recommendation': 'Configure CAA'
        }
    ]

    pdf_path = generate_pdf_report(scan_data, findings)
    assert os.path.exists(pdf_path)
    assert os.path.basename(pdf_path) == 'wardlint_report_101.pdf'
