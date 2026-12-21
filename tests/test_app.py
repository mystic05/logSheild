import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient
from app import app

client = TestClient(app)


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_redacts_email():
    response = client.post(
        "/v1/redact",
        json={"text": "Contact alice@example.com"},
    )

    assert response.status_code == 200
    assert "alice@example.com" not in response.json()["redacted_text"]
    assert "[REDACTED_EMAIL]" in response.json()["redacted_text"]


def test_redacts_api_key():
    response = client.post(
        "/v1/redact",
        json={"text": "api_key=abcDEF123456789"},
    )

    assert response.status_code == 200
    assert "abcDEF123456789" not in response.json()["redacted_text"]
