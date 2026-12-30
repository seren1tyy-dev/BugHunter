from __future__ import annotations

import ast
import re
from pathlib import Path

from bughunter.models import Finding, ScanResult

SUPPORTED = {".py": "python", ".js": "javascript", ".jsx": "javascript",
             ".ts": "typescript", ".tsx": "typescript"}


def _finding(rule_id: str, title: str, severity: str, confidence: str,
             filename: str, line: int, message: str, recommendation: str,
             snippet: str = "") -> Finding:
    return Finding(rule_id=rule_id, title=title, severity=severity,
                   confidence=confidence, filename=filename, line=max(1, line),
                   message=message, recommendation=recommendation, snippet=snippet[:240])


def scan_code(code: str, filename: str = "snippet.py") -> ScanResult:
    ext = Path(filename).suffix.lower()
    language = SUPPORTED.get(ext, "text")
    lines = code.splitlines()
    findings: list[Finding] = []

    if language == "python":
        try:
            ast.parse(code)
        except SyntaxError as exc:
            findings.append(_finding("PY-SYNTAX", "Syntax error", "high", "high",
                filename, exc.lineno or 1, exc.msg,
                "Correct the syntax near the reported line.",
                lines[(exc.lineno or 1)-1] if lines else ""))

        patterns = [
            (r"\beval\s*\(", "PY-DYNAMIC-EVAL", "Dynamic eval usage",
             "high", "high", "eval() executes dynamically constructed input.",
             "Avoid eval; parse input with a safe, explicit format."),
            (r"\bexec\s*\(", "PY-DYNAMIC-EXEC", "Dynamic exec usage",
             "high", "high", "exec() executes dynamically constructed code.",
             "Avoid exec or strictly isolate and validate trusted code."),
            (r"\bexcept\s*:", "PY-BARE-EXCEPT", "Bare except clause",
             "medium", "high", "A bare except catches nearly every exception, including interrupts.",
             "Catch the specific exception types you expect."),
            (r"\bassert\s+", "PY-ASSERT-RUNTIME", "Assert used for runtime validation",
             "low", "medium", "Assertions can be disabled with optimized Python execution.",
             "Use an explicit conditional and raise an exception for input validation."),
            (r"\bpassword\s*=\s*['\"][^'\"]{1,}['\"]", "PY-HARDCODED-SECRET",
             "Possible hard-coded password", "critical", "medium",
             "A credential appears to be assigned directly in source code.",
             "Move secrets to a secret manager or environment variable; rotate exposed credentials."),
        ]
    elif language in {"javascript", "typescript"}:
        patterns = [
            (r"\beval\s*\(", "JS-DYNAMIC-EVAL", "Dynamic eval usage", "high", "high",
             "eval() executes dynamically constructed JavaScript.",
             "Avoid eval and use explicit parsing or safe APIs."),
            (r"\binnerHTML\s*=", "JS-INNERHTML", "Potential unsafe innerHTML assignment",
             "high", "medium", "Assigning untrusted data to innerHTML can enable DOM XSS.",
             "Use textContent or sanitize with a trusted, well-maintained sanitizer."),
            (r"\bdebugger\s*;", "JS-DEBUGGER", "Debugger statement left in code",
             "low", "high", "A debugger statement may interrupt normal execution.",
             "Remove debugger statements before release."),
            (r"\b(?:const|let|var)\s+\w+\s*=\s*['\"][^'\"]{1,}['\"].*(?:password|secret|token)",
             "JS-HARDCODED-SECRET", "Possible hard-coded secret", "critical", "low",
             "A variable name suggests a secret is stored in source code.",
             "Load secrets from a secure runtime configuration and rotate exposed values."),
        ]
    else:
        patterns = []

    for pattern, rule_id, title, severity, confidence, message, recommendation in patterns:
        for i, line in enumerate(lines, start=1):
            if re.search(pattern, line, re.IGNORECASE):
                findings.append(_finding(rule_id, title, severity, confidence, filename,
                                         i, message, recommendation, line.strip()))

    unique = {(f.rule_id, f.line, f.message): f for f in findings}
    ordered = sorted(unique.values(), key=lambda f: (f.line, f.severity, f.rule_id))
    return ScanResult(filename=filename, language=language, findings=ordered)


def scan_path(path: str, max_files: int = 100) -> list[ScanResult]:
    target = Path(path).expanduser().resolve()
    if not target.exists():
        raise FileNotFoundError(f"Path does not exist: {target}")
    candidates = [target] if target.is_file() else sorted(
        p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in SUPPORTED
        and not any(part in {".git", ".venv", "node_modules", "__pycache__"} for part in p.parts)
    )
    results = []
    for file in candidates[:max(1, min(max_files, 500))]:
        if file.suffix.lower() not in SUPPORTED:
            continue
        try:
            content = file.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        results.append(scan_code(content, str(file)))
    return results
