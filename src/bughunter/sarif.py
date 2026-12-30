from __future__ import annotations

from pathlib import Path

from bughunter.models import ScanResult

SARIF_VERSION = "2.1.0"
SEVERITY_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def _artifact_uri(filename: str) -> str:
    path = Path(filename)
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.resolve().as_uri() if path.is_absolute() else path.as_posix()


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
                        "artifactLocation": {"uri": _artifact_uri(finding.filename)},
                        "region": {"startLine": finding.line, "snippet": {"text": finding.snippet}},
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
