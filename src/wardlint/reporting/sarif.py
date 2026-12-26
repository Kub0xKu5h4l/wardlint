import importlib.metadata
import json

from wardlint.core.models import ScanResult
from wardlint.mapping import get_references
from wardlint.remediation import get_fix


def generate_sarif_report(scan: ScanResult) -> dict:
    """Generate a SARIF 2.1.0 document from a ScanResult."""
    try:
        version = importlib.metadata.version("wardlint")
    except importlib.metadata.PackageNotFoundError:
        version = "1.0.0"

    passing_statuses = {
        'Present', 'Info', 'Valid', 'Normal', 'No Cookies',
        'Enabled', 'Yes', 'Unknown',
    }

    rules_map = {}
    results = []

    for f in scan.findings:
        # Only failing findings (same definition as get_references)
        if f.status in passing_statuses and not get_references(f.title, f.status):
            continue

        rule_id = f.title or "WardLintFinding"
        if rule_id not in rules_map:
            refs = get_references(f.title, f.status)
            fix_dict = get_fix(f.title, f.status)

            help_text_parts = [f.recommendation or "Review and remediate security finding."]
            if refs:
                help_text_parts.append(f"References: {', '.join(refs)}")
            if fix_dict:
                for k, v in fix_dict.items():
                    help_text_parts.append(f"Fix ({k}): {v}")

            rules_map[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": f.description[:150] if f.description else rule_id},
                "fullDescription": {"text": f.description or rule_id},
                "help": {"text": "\n".join(help_text_parts)},
                "properties": {
                    "tags": [f.category],
                    "security-severity": "7.0" if f.severity in ("Critical", "High") else "4.0" if f.severity == "Medium" else "1.0"
                }
            }
            if refs:
                rules_map[rule_id]["properties"]["references"] = refs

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
                        },
                        "region": {
                            "startLine": 1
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
                "references": get_references(f.title, f.status),
                "fix": get_fix(f.title, f.status)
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
                        "version": version,
                        "informationUri": "https://github.com/Kub0xKu5h4l/wardlint",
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
