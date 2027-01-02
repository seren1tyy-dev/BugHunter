from __future__ import annotations

import ast
import re
from pathlib import Path

from bughunter.models import Finding, ScanResult

SUPPORTED = {".py": "python", ".js": "javascript", ".jsx": "javascript",
             ".ts": "typescript", ".tsx": "typescript"}
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".mypy_cache",
             ".pytest_cache", ".ruff_cache", "dist", "build"}
MAX_FILE_BYTES = 1_000_000
MAX_TOTAL_BYTES = 20_000_000


def _finding(rule_id: str, title: str, severity: str, confidence: str,
             filename: str, line: int, message: str, recommendation: str,
             snippet: str = "") -> Finding:
    return Finding(rule_id=rule_id, title=title, severity=severity,
                   confidence=confidence, filename=filename, line=max(1, line),
                   message=message, recommendation=recommendation, snippet=snippet[:240])


def _python_findings(code: str, filename: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return [_finding("PY-SYNTAX", "Syntax error", "high", "high", filename,
                         exc.lineno or 1, exc.msg,
                         "Correct the syntax near the reported line.",
                         lines[(exc.lineno or 1) - 1] if lines else "")]

    for node in ast.walk(tree):
        line = getattr(node, "lineno", 1)
        snippet = lines[line - 1].strip() if line <= len(lines) else ""
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id in {"eval", "exec"}):
                rule = "PY-DYNAMIC-EVAL" if node.func.id == "eval" else "PY-DYNAMIC-EXEC"
                findings.append(_finding(
                    rule, f"Dynamic {node.func.id} usage", "high", "high", filename, line,
                    f"{node.func.id}() executes dynamically supplied Python code.",
                    "Avoid dynamic code execution; use a constrained parser or explicit dispatch.",
                    snippet))
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in {"run", "Popen", "call", "check_call", "check_output"}):
                shell_enabled = any(
                    keyword.arg == "shell"
                    and isinstance(keyword.value, ast.Constant)
                    and keyword.value.value is True
                    for keyword in node.keywords
                )
                if shell_enabled:
                    findings.append(_finding(
                        "PY-SUBPROCESS-SHELL", "Subprocess invoked with shell=True",
                        "high", "high", filename, line,
                        "shell=True passes command text through a system shell and can enable command injection when input is untrusted.",
                        "Pass an argument list with shell=False and validate any user-controlled arguments.",
                        snippet))
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            findings.append(_finding(
                "PY-BARE-EXCEPT", "Bare except clause", "medium", "high", filename, line,
                "A bare except catches nearly every exception, including interrupts.",
                "Catch the specific exception types you expect.", snippet))
        if isinstance(node, ast.Assert):
            findings.append(_finding(
                "PY-ASSERT-RUNTIME", "Assert used for runtime validation", "low", "medium",
                filename, line, "Assertions can be disabled with optimized Python execution.",
                "Use an explicit conditional and raise an exception for input validation.", snippet))
        targets: list[ast.expr] = []
        value: ast.expr | None = None
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            value = node.value
        if value is not None and isinstance(value, ast.Constant) and isinstance(value.value, str):
            for target in targets:
                names = [n.id.lower() for n in ast.walk(target) if isinstance(n, ast.Name)]
                if any(re.search(r"(password|passwd|secret|api_key|token)", name) for name in names):
                    findings.append(_finding(
                        "PY-HARDCODED-SECRET", "Possible hard-coded secret", "critical", "medium",
                        filename, line, "A string literal is assigned to a secret-like variable.",
                        "Load credentials from a secret manager or environment variable and rotate exposed values.",
                        snippet))
                    break
    return findings


def _mask_js_comments(line: str, in_block: bool) -> tuple[str, bool]:
    """Mask comments while preserving quoted text and character positions."""
    chars = list(line)
    quote = ""
    escaped = False
    i = 0
    while i < len(chars):
        if in_block:
            end = line.find("*/", i)
            stop = len(chars) if end < 0 else end + 2
            for j in range(i, stop):
                chars[j] = " "
            if end < 0:
                return "".join(chars), True
            in_block = False
            i = stop
            continue
        ch = line[i]
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = ""
            i += 1
            continue
        if ch in {"'", '"'} or ch == chr(96):
            quote = ch
            i += 1
            continue
        if line.startswith("//", i):
            for j in range(i, len(chars)):
                chars[j] = " "
            break
        if line.startswith("/*", i):
            in_block = True
            continue
        i += 1
    return "".join(chars), in_block


def _mask_js_strings(line: str) -> str:
    """Mask quoted literals so code-pattern rules do not match example text."""
    chars = list(line)
    quote = ""
    escaped = False
    start = -1
    for i, ch in enumerate(line):
        if not quote:
            if ch in {"'", '"'} or ch == chr(96):
                quote = ch
                start = i
            continue
        if escaped:
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == quote:
            for j in range(start, i + 1):
                chars[j] = " "
            quote = ""
            start = -1
    if quote and start >= 0:
        for j in range(start, len(chars)):
            chars[j] = " "
    return "".join(chars)

def scan_code(code: str, filename: str = "snippet.py") -> ScanResult:
    ext = Path(filename).suffix.lower()
    language = SUPPORTED.get(ext, "text")
    lines = code.splitlines()
    if language == "python":
        findings = _python_findings(code, filename, lines)
    elif language in {"javascript", "typescript"}:
        findings = []
        in_block = False
        patterns = [
            (r"\beval\s*\(", "JS-DYNAMIC-EVAL", "Dynamic eval usage", "high", "high",
             "eval() executes dynamically constructed JavaScript.",
             "Avoid eval and use explicit parsing or safe APIs."),
            (r"\binnerHTML\s*=", "JS-INNERHTML", "Potential unsafe innerHTML assignment",
             "high", "medium", "Untrusted data assigned to innerHTML can enable DOM XSS.",
             "Use textContent or sanitize with a trusted, maintained sanitizer."),
            (r"\bdocument\s*\.\s*write(?:ln)?\s*\(", "JS-DOCUMENT-WRITE", "Potential unsafe document.write usage",
             "high", "medium", "document.write() can inject markup and create DOM-based injection risks when data is untrusted.",
             "Prefer DOM APIs such as createElement and textContent; validate inserted data."),
            (r"\bdebugger\s*;?", "JS-DEBUGGER", "Debugger statement left in code",
             "low", "high", "A debugger statement may interrupt normal execution.",
             "Remove debugger statements before release."),
            (r"\b(?:const|let|var)\s+\w*(?:password|secret|token|apiKey)\w*\s*=\s*['\"][^'\"]{4,}['\"]",
             "JS-HARDCODED-SECRET", "Possible hard-coded secret", "critical", "medium",
             "A string literal is assigned to a secret-like variable.",
             "Load credentials from secure runtime configuration and rotate exposed values."),
        ]
        for number, line in enumerate(lines, 1):
            visible, in_block = _mask_js_comments(line, in_block)
            code_only = _mask_js_strings(visible)
            for pattern, rule, title, severity, confidence, message, recommendation in patterns:
                candidate = visible if rule == "JS-HARDCODED-SECRET" else code_only
                if re.search(pattern, candidate, re.IGNORECASE):
                    findings.append(_finding(rule, title, severity, confidence, filename,
                                             number, message, recommendation, line.strip()))
    else:
        findings = []
    unique = {(f.rule_id, f.line, f.message): f for f in findings}
    ordered = sorted(unique.values(), key=lambda f: (f.line, f.rule_id))
    return ScanResult(filename=filename, language=language, findings=ordered)


def scan_path(path: str, max_files: int = 100, max_file_bytes: int = MAX_FILE_BYTES,
              max_total_bytes: int = MAX_TOTAL_BYTES) -> list[ScanResult]:
    raw = Path(path).expanduser()
    if raw.is_symlink():
        raise PermissionError("Symbolic links are not scanned.")
    target = raw.resolve(strict=True)
    if not target.is_file() and not target.is_dir():
        raise ValueError("Path must be a regular file or directory.")
    if max_files < 1 or max_file_bytes < 1 or max_total_bytes < 1:
        raise ValueError("Scan limits must be positive.")
    if target.is_file():
        candidates = [target] if target.suffix.lower() in SUPPORTED else []
    else:
        candidates = []
        for candidate in sorted(target.rglob("*")):
            if any(part in SKIP_DIRS for part in candidate.relative_to(target).parts):
                continue
            if candidate.is_symlink() or not candidate.is_file():
                continue
            if candidate.suffix.lower() in SUPPORTED:
                candidates.append(candidate)
    results: list[ScanResult] = []
    total_bytes = 0
    for file in candidates:
        if len(results) >= min(max_files, 500):
            break
        try:
            size = file.stat().st_size
            if size > max_file_bytes or total_bytes + size > max_total_bytes:
                continue
            content = file.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        total_bytes += size
        results.append(scan_code(content, str(file)))
    return results
