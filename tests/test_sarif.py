from wardlint.core.models import Finding, ScanResult
from wardlint.reporting.sarif import generate_sarif_report


def test_generate_sarif_report():
    finding = Finding(
        title="Missing Security Headers",
        category="Headers",
        severity="High",
        status="Vulnerable",
        description="The X-Frame-Options header is missing.",
        recommendation="Add X-Frame-Options: DENY",
        references=["CWE-693", "OWASP-A05:2021"]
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
        findings=[finding]
    )

    sarif_data = generate_sarif_report(scan)
    assert sarif_data["version"] == "2.1.0"
    assert "$schema" in sarif_data
    assert len(sarif_data["runs"]) == 1

    run = sarif_data["runs"][0]
    assert run["tool"]["driver"]["name"] == "WardLint"
    assert len(run["results"]) == 1

    result = run["results"][0]
    assert result["ruleId"] == "Missing Security Headers"
    assert "http://example.com" in result["message"]["text"]
    assert result["level"] == "error" # High severity maps to error

    # Check locations use relative artifact URI, not http(s) target URL
    assert len(result["locations"]) == 1
    loc = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert not loc.startswith("http")
    assert loc == "wardlint-scan"

    # Check target URL in properties
    assert result["properties"]["target_url"] == "http://example.com"
