import html

from wardlint.mapping import get_references
from wardlint.remediation import get_fix
from wardlint.reporting.pdf import generate_pdf_report


def test_pdf_remediation_content_and_layout(tmp_path, monkeypatch):
    reports_dir = str(tmp_path / 'reports')
    monkeypatch.setenv('WARDLINT_REPORTS_DIR', reports_dir)

    captured_stories = []
    monkeypatch.setattr('wardlint.reporting.pdf.SimpleDocTemplate.build', lambda self, story: captured_stories.append(story))

    failing_check_names = [
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy",
        "HSTS Configuration",
        "CSP Security Directives",
        "X-Frame-Options Value",
        "Referrer-Policy Value",
        "X-Content-Type-Options Value",
        "Cookie Secure Flag",
        "Cookie HttpOnly Flag",
        "Cookie SameSite Flag",
        "HTTPS Encryption",
        "SSL Certificate Expiry",
        "SSL Certificate Verification",
        "SSL Connection",
        "SSL Check",
        "HTTP to HTTPS Upgrade",
        "Excessive Redirects",
        "Missing SRI Integrity",
        "Mixed Content",
        "Unsafe Target Blank",
        "Insecure Form Action",
        "SPF Record",
        "DMARC Record",
        "CAA Record",
        "security.txt"
    ]

    findings = []
    for name in failing_check_names:
        refs = get_references(name, 'Missing')
        assert isinstance(refs, list) and len(refs) > 0, f"get_references returned empty for {name}"
        findings.append({
            'category': 'Security & Trust',
            'check_name': name,
            'status': 'Missing',
            'severity': 'High',
            'description': f'Test finding for {name} <script>&</script>',
            'recommendation': f'Fix {name} <script>&</script>'
        })

    # Add a passing finding (should get no remediation block)
    findings.append({
        'category': 'Security Headers',
        'check_name': 'X-Frame-Options',
        'status': 'Present',
        'severity': 'Info',
        'description': 'Present',
        'recommendation': 'OK'
    })

    scan_data = {
        'id': 303,
        'target_url': 'https://example.com',
        'final_url': 'https://example.com',
        'status_code': 200,
        'response_time': 0.2,
        'server_header': 'nginx',
        'content_type': 'text/html',
        'https_enabled': 'Yes',
        'ssl_valid': 'Valid',
        'score': 20,
        'risk_level': 'High Risk',
        'created_at': '2026-12-26 10:00:00'
    }

    pdf_path = generate_pdf_report(scan_data, findings)
    assert len(captured_stories) == 1
    story_texts = [str(elem.text) for elem in captured_stories[0] if hasattr(elem, 'text') and elem.text]
    full_story_text = " ".join(story_texts)

    # Assert number of story texts starting with "<b>Check:</b>" equals len(failing_check_names)
    check_headers = [t for t in story_texts if t.startswith("<b>Check:</b>")]
    assert len(check_headers) == len(failing_check_names)

    # Verify every failing check's references and get_fix values are present
    for name in failing_check_names:
        refs = get_references(name, 'Missing')
        fix = get_fix(name, 'Missing')
        for r in refs:
            assert html.escape(r) in full_story_text or r in full_story_text
        if fix:
            for val in fix.values():
                for line in val.split('\n'):
                    if line.strip():
                        assert html.escape(line.strip()) in full_story_text or line.strip() in full_story_text

    # Verify passing finding has no remediation block
    # Also verify raw unescaped script tags do not appear unescaped in story text
    assert "<script>" not in full_story_text
    assert pdf_path.endswith('wardlint_report_303.pdf')
