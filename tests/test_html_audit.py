from wardlint.checks.html_audit import scan_html_audit


def test_html_audit_sri_missing():
    html = b'<html><head><script src="https://cdn.example.com/script.js"></script></head><body></body></html>'
    findings = scan_html_audit(html, 'https://example.com')
    assert any(f['check_name'] == 'Missing SRI Integrity' and f['status'] == 'Missing' for f in findings)


def test_html_audit_sri_present():
    html = b'<html><head><script src="https://cdn.example.com/script.js" integrity="sha384-..."></script></head><body></body></html>'
    findings = scan_html_audit(html, 'https://example.com')
    assert not any(f['check_name'] == 'Missing SRI Integrity' and f['status'] == 'Missing' for f in findings)


def test_html_audit_mixed_content():
    html = b'<html><head><link rel="stylesheet" href="http://example.com/style.css"></head><body></body></html>'
    findings = scan_html_audit(html, 'https://example.com')
    assert any(f['check_name'] == 'Mixed Content' and f['status'] == 'Insecure' for f in findings)


def test_html_audit_target_blank_missing_noopener():
    html = b'<html><body><a href="https://external.com" target="_blank">External</a></body></html>'
    findings = scan_html_audit(html, 'https://example.com')
    assert any(f['check_name'] == 'Unsafe Target Blank' and f['status'] == 'Insecure' for f in findings)


def test_html_audit_target_blank_with_noopener():
    html = b'<html><body><a href="https://external.com" target="_blank" rel="noopener">External</a></body></html>'
    findings = scan_html_audit(html, 'https://example.com')
    assert not any(f['check_name'] == 'Unsafe Target Blank' and f['status'] == 'Insecure' for f in findings)


def test_html_audit_insecure_form():
    html = b'<html><body><form action="http://example.com/login" method="POST"><input type="password" name="pw"></form></body></html>'
    findings = scan_html_audit(html, 'https://example.com')
    assert any(f['check_name'] == 'Insecure Form Action' and f['status'] == 'Insecure' for f in findings)
