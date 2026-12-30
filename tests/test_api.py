from fastapi.testclient import TestClient

from bughunter.api import app

client = TestClient(app)


def test_health():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_scan_endpoint():
    response = client.post("/api/scan", json={
        "filename": "test.py", "code": "value = eval(input())"
    })
    assert response.status_code == 200
    assert response.json()["findings"][0]["rule_id"] == "PY-DYNAMIC-EVAL"
