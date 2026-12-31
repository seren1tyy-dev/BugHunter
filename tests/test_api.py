from fastapi.testclient import TestClient

from bughunter.api import app

client = TestClient(app)


def test_health():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.json()["version"] == "0.2.0"


def test_scan_endpoint():
    response = client.post("/api/scan", json={
        "filename": "test.py", "code": "value = eval(input())"
    })
    assert response.status_code == 200
    data = response.json()
    assert data["findings"][0]["rule_id"] == "PY-DYNAMIC-EVAL"
    assert "ai_explanation" in data["findings"][0]
    assert data["ml_assessment"] is None
    assert data["summary"]["finding_count"] == 1
    assert data["summary"]["by_severity"]["high"] == 1


def test_scan_rejects_oversized_source():
    response = client.post("/api/scan", json={
        "filename": "test.py", "code": "x" * 200_001
    })
    assert response.status_code == 422


def test_path_scan_disabled_without_explicit_root(monkeypatch):
    monkeypatch.delenv("BUGHUNTER_SCAN_ROOT", raising=False)
    response = client.post("/api/scan-path", json={"path": "."})
    assert response.status_code == 403


def test_path_scan_is_confined_to_configured_root(monkeypatch, tmp_path):
    root = tmp_path / "trusted"
    root.mkdir()
    (root / "sample.py").write_text("value = eval(input())", encoding="utf-8")
    monkeypatch.setenv("BUGHUNTER_SCAN_ROOT", str(root))
    allowed = client.post("/api/scan-path", json={"path": "sample.py"})
    assert allowed.status_code == 200
    assert allowed.json()["finding_count"] == 1
    assert allowed.json()["summary"]["files_scanned"] == 1
    assert allowed.json()["summary"]["by_severity"]["high"] == 1
    denied = client.post("/api/scan-path", json={"path": "../outside.py"})
    assert denied.status_code == 403
