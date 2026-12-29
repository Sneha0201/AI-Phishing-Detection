import pytest
from app import app, is_valid_url

@pytest.fixture
def client():
    app.config["TESTING"] = True
    app.config["WTF_CSRF_ENABLED"] = False

    with app.test_client() as client:
        yield client

def test_valid_url():
    assert is_valid_url("https://example.com") is True

def test_invalid_url():
    assert is_valid_url("not-a-valid-url") is False

def test_url_without_scheme():
    assert is_valid_url("example.com") is False

def test_login_page(client):
    response = client.get("/login")
    assert response.status_code == 200

def test_register_page(client):
    response = client.get("/register")
    assert response.status_code == 200

def test_dashboard_requires_login(client):
    response = client.get("/dashboard")
    assert response.status_code == 302

def test_history_requires_login(client):
    response = client.get("/history")
    assert response.status_code == 302