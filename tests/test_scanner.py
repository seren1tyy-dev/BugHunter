from bughunter.scanner import scan_code


def test_detects_python_eval_and_bare_except():
    result = scan_code('value = eval(input())\ntry:\n    run()\nexcept:\n    pass\n', "demo.py")
    rules = {finding.rule_id for finding in result.findings}
    assert "PY-DYNAMIC-EVAL" in rules
    assert "PY-BARE-EXCEPT" in rules


def test_detects_syntax_error():
    result = scan_code("def broken(:\n    pass\n", "broken.py")
    assert any(f.rule_id == "PY-SYNTAX" for f in result.findings)


def test_detects_javascript_innerhtml():
    result = scan_code("node.innerHTML = userInput;", "demo.js")
    assert any(f.rule_id == "JS-INNERHTML" for f in result.findings)


def test_unsupported_language_returns_no_findings():
    result = scan_code("some random text", "notes.txt")
    assert result.language == "text"
    assert result.findings == []
