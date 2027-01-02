from pathlib import Path

from bughunter.scanner import scan_code, scan_path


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


def test_detects_document_write_but_ignores_string_examples():
    result = scan_code('document.write(userInput);\nconst note = "document.write(example)";', "demo.js")
    assert [item.rule_id for item in result.findings] == ["JS-DOCUMENT-WRITE"]


def test_unsupported_language_returns_no_findings():
    result = scan_code("some random text", "notes.txt")
    assert result.language == "text"
    assert result.findings == []


def test_python_comments_and_strings_do_not_trigger_code_rules():
    code = '# eval(user_input)\nmessage = "eval(user_input)"\n'
    result = scan_code(code, "safe.py")
    assert result.findings == []


def test_detects_python_secret_assignment_with_ast():
    result = scan_code('API_TOKEN = "example-secret-value"\n', "config.py")
    assert [item.rule_id for item in result.findings] == ["PY-HARDCODED-SECRET"]


def test_detects_js_secret_and_ignores_comments():
    result = scan_code('// const apiToken = "not-real-secret"\nconst apiToken = "example-secret";',
                       "config.js")
    assert [item.rule_id for item in result.findings] == ["JS-HARDCODED-SECRET"]


def test_scan_path_skips_oversized_files(tmp_path: Path):
    small = tmp_path / "small.py"
    large = tmp_path / "large.py"
    small.write_text("value = eval(input())", encoding="utf-8")
    large.write_text("#" + ("x" * 100), encoding="utf-8")
    results = scan_path(str(tmp_path), max_file_bytes=50)
    assert len(results) == 1
    assert results[0].filename.endswith("small.py")


def test_scan_path_rejects_symlink(tmp_path: Path):
    target = tmp_path / "target.py"
    target.write_text("pass", encoding="utf-8")
    link = tmp_path / "link.py"
    try:
        link.symlink_to(target)
    except OSError:
        return
    import pytest
    with pytest.raises(PermissionError):
        scan_path(str(link))


def test_scan_path_rejects_invalid_limits(tmp_path: Path):
    import pytest
    with pytest.raises(ValueError):
        scan_path(str(tmp_path), max_files=0)

def test_javascript_strings_do_not_trigger_code_pattern_rules():
    result = scan_code('const example = "element.innerHTML = userInput;";', "example.js")
    assert result.findings == []


def test_javascript_eval_is_detected_but_comment_is_ignored():
    result = scan_code('// eval(userInput)\neval(userInput);', "example.js")
    assert [item.rule_id for item in result.findings] == ["JS-DYNAMIC-EVAL"]

def test_sarif_export_contains_rule_and_source_location():
    from bughunter.sarif import to_sarif

    result = scan_code("value = eval(input())", "app.py")
    report = to_sarif([result])
    assert report["version"] == "2.1.0"
    finding = report["runs"][0]["results"][0]
    assert finding["ruleId"] == "PY-DYNAMIC-EVAL"
    assert finding["locations"][0]["physicalLocation"]["region"]["startLine"] == 1

def test_local_ml_assessment_is_disabled_without_model_path(monkeypatch):
    from bughunter.ml import assess_code

    monkeypatch.delenv("BUGHUNTER_ML_MODEL_PATH", raising=False)
    assert assess_code("print('hello')") is None

def test_javascript_template_strings_do_not_trigger_code_pattern_rules():
    result = scan_code('const example = `node.innerHTML = userInput;`;', "example.js")
    assert result.findings == []


def test_detects_python_subprocess_shell_true():
    code = "import subprocess\\nsubprocess.run('echo ' + user_input, shell=True)\\n"
    result = scan_code(code, "unsafe.py")
    assert [item.rule_id for item in result.findings] == ["PY-SUBPROCESS-SHELL"]


def test_python_subprocess_shell_false_is_not_flagged():
    code = "import subprocess\\nsubprocess.run(['echo', user_input], shell=False)\\n"
    result = scan_code(code, "safe.py")
    assert result.findings == []
