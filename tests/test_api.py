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
    assert response.json()["findings"][0]["rule_id"] == "PY-DYNAMIC-EVAL"
    assert "ai_explanation" in response.json()["findings"][0]
    assert response.json()["ml_assessment"] is None


def test_scan_rejects_oversized_source():
    response = client.post("/api/scan", json={
        "filename": "test.py", "code": "x" * 200_001
    })
    assert response.status_code == 422


def test_path_scan_disabled_without_explicit_root(monkeypatch):
    monkeypatch.delenv("BUGHUNTER_SCAN_ROOT", raising=False)
    response = client.post("/api/scan-path", json={"path": "."})
    assert response.status_code == 403
