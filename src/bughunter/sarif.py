from __future__ import annotations

from bughunter.models import ScanResult

SARIF_VERSION = "2.1.0"
SEVERITY_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def to_sarif(results: list[ScanResult]) -> dict:
    rules: dict[str, dict] = {}
    locations = []
    for result in results:
        for finding in result.findings:
            rules.setdefault(finding.rule_id, {
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.message},
                "defaultConfiguration": {"level": SEVERITY_LEVELS.get(finding.severity, "warning")},
                "help": {"text": finding.recommendation},
                "properties": {"confidence": finding.confidence, "severity": finding.severity},
            })
            locations.append({
                "ruleId": finding.rule_id,
                "level": SEVERITY_LEVELS.get(finding.severity, "warning"),
                "message": {"text": finding.message},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.filename},
                        "region": {"startLine": finding.line},
                    }
                }],
                "properties": {
                    "confidence": finding.confidence,
                    "snippet": finding.snippet,
                    "recommendation": finding.recommendation,
                },
            })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "BugHunter AI",
                    "informationUri": "https://github.com/seren1tyy-dev/BugHunter",
                    "rules": list(rules.values()),
                }
            },
            "results": locations,
        }],
    }
