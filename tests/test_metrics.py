from bughunter.metrics import summarize_results
from bughunter.models import Finding, ScanResult


def finding(rule: str, severity: str, filename: str = "app.py") -> Finding:
    return Finding(
        rule_id=rule, title=rule, severity=severity, confidence="high",
        filename=filename, line=1, message="test", recommendation="review",
    )


def test_summary_counts_severities_rules_and_files():
    results = [
        ScanResult(filename="a.py", language="python",
                   findings=[finding("PY-DYNAMIC-EVAL", "high"),
                             finding("PY-BARE-EXCEPT", "medium")]),
        ScanResult(filename="b.js", language="javascript",
                   findings=[finding("JS-INNERHTML", "high", "b.js")]),
        ScanResult(filename="clean.py", language="python", findings=[]),
    ]
    summary = summarize_results(results)
    assert summary["files_scanned"] == 3
    assert summary["files_with_findings"] == 2
    assert summary["finding_count"] == 3
    assert summary["by_severity"] == {
        "critical": 0, "high": 2, "medium": 1, "low": 0, "info": 0
    }
    assert summary["by_rule"] == {
        "JS-INNERHTML": 1, "PY-BARE-EXCEPT": 1, "PY-DYNAMIC-EVAL": 1
    }


def test_empty_scan_has_zeroed_summary():
    assert summarize_results([]) == {
        "files_scanned": 0, "files_with_findings": 0, "finding_count": 0,
        "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "by_rule": {},
    }
