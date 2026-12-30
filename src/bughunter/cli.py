from __future__ import annotations

import argparse
import json
import sys

import uvicorn

from bughunter.sarif import to_sarif
from bughunter.scanner import scan_path

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def main():
    parser = argparse.ArgumentParser(prog="bughunter", description="BugHunter AI code scanner")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Scan a file or directory")
    scan.add_argument("path")
    output = scan.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="Output JSON")
    output.add_argument("--sarif", action="store_true", help="Output SARIF 2.1.0 for code-scanning tools")
    scan.add_argument("--max-files", type=int, default=100, help="Maximum files to inspect (1-500)")
    scan.add_argument("--fail-on", choices=["low", "medium", "high", "critical"],
                      help="Exit with status 1 when a finding at or above this severity exists")
    serve = sub.add_parser("serve", help="Start the local dashboard/API")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    if args.command == "serve":
        uvicorn.run("bughunter.api:app", host=args.host, port=args.port, reload=False)
        return
    try:
        results = scan_path(args.path, max_files=args.max_files)
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    if args.sarif:
        print(json.dumps(to_sarif(results), indent=2))
    elif args.json:
        print(json.dumps([r.model_dump() for r in results], indent=2))
    else:
        total = 0
        for result in results:
            print(f"\n{result.filename} [{result.language}]")
            for finding in result.findings:
                total += 1
                print(f"  [{finding.severity.upper()}] {finding.rule_id} L{finding.line}: {finding.title}")
                print(f"    {finding.message}")
                print(f"    Fix: {finding.recommendation}")
        print(f"\nScanned {len(results)} file(s); {total} finding(s).")
    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold
               for result in results for f in result.findings):
            raise SystemExit(1)


if __name__ == "__main__":
    main()
