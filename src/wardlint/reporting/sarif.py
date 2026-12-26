import json

from wardlint.core.models import ScanResult


def generate_sarif_report(scan: ScanResult) -> dict:
    """Generate a SARIF 2.1.0 document from a ScanResult."""
    rules_map = {}
    results = []

    for f in scan.findings:
        rule_id = f.title or "WardLintFinding"
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "name": rule_id,
                "shortDescription": {"text": f.description[:150] if f.description else rule_id},
                "fullDescription": {"text": f.description or rule_id},
                "help": {"text": f.recommendation or "Review and remediate security finding."},
                "properties": {
                    "tags": [f.category],
                    "security-severity": "7.0" if f.severity in ("Critical", "High") else "4.0" if f.severity == "Medium" else "1.0"
                }
            }
            if f.references:
                rules_map[rule_id]["properties"]["references"] = f.references

        sev = f.severity.lower()
        if sev in ("critical", "high", "error"):
            level = "error"
        elif sev in ("medium", "warning"):
            level = "warning"
        else:
            level = "note"

        result_obj = {
            "ruleId": rule_id,
            "level": level,
            "message": {
                "text": f"Target URL: {scan.url} | Finding: {f.title} | Description: {f.description} | Recommendation: {f.recommendation}"
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": "wardlint-scan"
                        }
                    }
                }
            ],
            "properties": {
                "target_url": scan.url,
                "final_url": scan.final_url,
                "category": f.category,
                "severity": f.severity,
                "status": f.status,
                "references": f.references,
                "fix": f.fix
            }
        }
        results.append(result_obj)

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "WardLint",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/WardLint/WardLint",
                        "rules": list(rules_map.values())
                    }
                },
                "results": results
            }
        ]
    }
    return sarif


def generate_sarif_string(scan: ScanResult) -> str:
    return json.dumps(generate_sarif_report(scan), indent=2)
