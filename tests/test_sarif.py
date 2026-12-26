import sys
from wardlint.core.models import Finding, ScanResult
from wardlint.reporting.sarif import generate_sarif_report


def test_generate_sarif_report():
    f_pass = Finding(
        title="Valid Header",
        category="Headers",
        severity="Info",
        status="Present",
        description="Header is present.",
        recommendation="None"
    )
    f_fail = Finding(
        title="X-Frame-Options",
        category="Headers",
        severity="High",
        status="Missing",
        description="The X-Frame-Options header is missing.",
        recommendation="Add X-Frame-Options: DENY",
        references=["CWE-1021"],
        fix={"nginx": "add_header X-Frame-Options DENY;"}
    )
    scan = ScanResult(
        url="http://example.com",
        final_url="http://example.com/",
        status_code=200,
        response_time=0.1,
        server_header="Apache",
        content_type="text/html",
        https_enabled="No",
        ssl_valid="No",
        score=70,
        risk_level="Medium",
        findings=[f_pass, f_fail]
    )

    sarif_data = generate_sarif_report(scan)
    assert sarif_data["version"] == "2.1.0"
    assert "$schema" in sarif_data
    assert len(sarif_data["runs"]) == 1

    run = sarif_data["runs"][0]
    assert run["tool"]["driver"]["name"] == "WardLint"
    assert run["tool"]["driver"]["informationUri"] == "https://github.com/Kub0xKu5h4l/wardlint"

    # Only failing finding should be included (f_pass is Present)
    assert len(run["results"]) == 1
    assert len(run["tool"]["driver"]["rules"]) == 1

    rule = run["tool"]["driver"]["rules"][0]
    assert rule["id"] == "X-Frame-Options"

    result = run["results"][0]
    assert result["ruleId"] == "X-Frame-Options"
    assert result["level"] == "error"

    # Location check (relative URI and startLine 1)
    loc = result["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "wardlint-scan"
    assert loc["region"]["startLine"] == 1

    # Help text includes references and fix
    assert "CWE-1021" in rule["help"]["text"]
    assert "nginx" in rule["help"]["text"]

def test_reporting_init_no_pdf_import():
    if 'wardlint.reporting.pdf' in sys.modules:
        del sys.modules['wardlint.reporting.pdf']
    import wardlint.reporting
    assert 'wardlint.reporting.pdf' not in sys.modules
