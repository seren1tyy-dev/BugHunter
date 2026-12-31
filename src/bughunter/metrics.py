"""Deterministic summaries for BugHunter scan results."""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable

from bughunter.models import ScanResult

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def summarize_results(results: Iterable[ScanResult]) -> dict[str, object]:
    """Return stable totals by severity, rule and file for CLI/API reporting."""
    items = list(results)
    severities: Counter[str] = Counter()
    rules: Counter[str] = Counter()
    files_with_findings = 0
    finding_count = 0

    for result in items:
        if result.findings:
            files_with_findings += 1
        for finding in result.findings:
            severity = finding.severity.lower()
            severities[severity] += 1
            rules[finding.rule_id] += 1
            finding_count += 1

    ordered_severities = {name: severities[name] for name in SEVERITY_ORDER}
    ordered_severities.update(
        {name: count for name, count in sorted(severities.items())
         if name not in SEVERITY_ORDER}
    )
    return {
        "files_scanned": sum(max(0, result.files_scanned) for result in items),
        "files_with_findings": files_with_findings,
        "finding_count": finding_count,
        "by_severity": ordered_severities,
        "by_rule": dict(sorted(rules.items())),
    }
