from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if not (ROOT / "vectorizer.pkl").exists() or not (ROOT / "phishing_model.pkl").exists():
    pytest.skip(
        "Model files are missing. Run 'python train_phishing_model.py' first.",
        allow_module_level=True,
    )

from fastapi.testclient import TestClient  # noqa: E402

from main import app, get_risk_level  # noqa: E402

client = TestClient(app)


def test_phishing_email_is_flagged():
    response = client.post("/predict", json={
        "content": "URGENT: your account is suspended. Verify your password now at "
                   "http://192.168.4.20/login or https://bit.ly/x1"
    })
    assert response.status_code == 200
    body = response.json()
    assert body["is_phishing"] is True
    assert body["risk_level"] == "phishing"
    assert 0 <= body["phishing_probability"] <= 100
    assert set(body["details"]) == {"nlp_model_score", "link_threat_score"}


def test_safe_email_is_not_flagged():
    response = client.post("/predict", json={
        "content": "Hi team, the meeting moved to 3pm tomorrow. See you there."
    })
    assert response.status_code == 200
    body = response.json()
    assert body["is_phishing"] is False
    assert body["risk_level"] == "safe"


@pytest.mark.parametrize("score, expected", [
    (0, "safe"),
    (49.99, "safe"),
    (50, "suspicious"),
    (69.99, "suspicious"),
    (70, "phishing"),
    (100, "phishing"),
])
def test_risk_level_boundaries(score, expected):
    assert get_risk_level(score) == expected


def test_empty_content_returns_400():
    response = client.post("/predict", json={"content": "   "})
    assert response.status_code == 400


def test_missing_field_returns_422():
    response = client.post("/predict", json={})
    assert response.status_code == 422
