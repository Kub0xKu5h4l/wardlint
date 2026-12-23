from wardlint.reporting.pdf import generate_pdf_report

def test_generate_pdf_report(tmp_path, monkeypatch):
    monkeypatch.setattr('wardlint.reporting.pdf.REPORTS_DIR', str(tmp_path))
    scan_dict = {
        'id': 1,
        'target_url': 'https://example.com',
        'final_url': 'https://example.com',
        'status_code': 200,
        'response_time': 0.12,
        'server_header': 'TestServer',
        'content_type': 'text/html',
        'https_enabled': 'Yes',
        'ssl_valid': 'Valid',
        'score': 85,
        'risk_level': 'Low Risk',
        'created_at': '2026-12-23 00:00:00'
    }
    findings = [
        {
            'category': 'Security Headers',
            'check_name': 'Content-Security-Policy',
            'status': 'Missing',
            'severity': 'Medium',
            'description': 'CSP missing',
            'recommendation': 'Add CSP'
        }
    ]
    pdf_path = generate_pdf_report(scan_dict, findings)
    assert pdf_path.endswith('.pdf')
