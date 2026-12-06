from fastapi.testclient import TestClient
from api.main import app

client = TestClient(app)


def test_behavior_model_info_endpoint():
    response = client.get("/atm-behavior/model-info")
    assert response.status_code == 200
    payload = response.json()
    assert payload["model"] == "IsolationForest"
    assert payload["training_rows"] == 5000
    assert "synthetic" in payload["training_source"].lower()


def test_behavior_summary_endpoint():
    response = client.get("/atm-behavior/summary")
    assert response.status_code == 200
    assert "total_alerts" in response.json()


def test_behavior_analysis_rejects_unknown_atm():
    response = client.post("/atm-behavior/analyze?atm_id=ATM-999")
    assert response.status_code == 404
