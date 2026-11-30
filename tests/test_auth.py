from app.core.security import create_access_token

CREDS = {"email": "Student@Example.com", "password": "correct-horse-1", "full_name": "Test"}


def register(client, **overrides):
    return client.post("/auth/register", json={**CREDS, **overrides})


def login(client, email="student@example.com", password="correct-horse-1"):
    return client.post("/auth/login", data={"username": email, "password": password})


def test_register_creates_user_and_hides_password(client):
    response = register(client)
    assert response.status_code == 201
    body = response.json()
    assert body["email"] == "student@example.com"  # stored lowercase
    assert "password" not in body and "hashed_password" not in body


def test_duplicate_email_is_rejected_case_insensitively(client):
    assert register(client).status_code == 201
    assert register(client, email="STUDENT@example.com").status_code == 409


def test_short_password_is_rejected(client):
    assert register(client, password="short").status_code == 422


def test_invalid_email_is_rejected(client):
    assert register(client, email="not-an-email").status_code == 422


def test_login_success_and_me(client):
    register(client)
    response = login(client)
    assert response.status_code == 200
    token = response.json()["access_token"]
    me = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["email"] == "student@example.com"


def test_login_is_case_insensitive_on_email(client):
    register(client)
    assert login(client, email="STUDENT@EXAMPLE.COM").status_code == 200


def test_wrong_password_and_unknown_user_get_same_error(client):
    register(client)
    wrong = login(client, password="wrong-password-1")
    unknown = login(client, email="nobody@example.com")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


def test_me_requires_a_token(client):
    assert client.get("/auth/me").status_code == 401


def test_tampered_token_is_rejected(client):
    register(client)
    token = login(client).json()["access_token"]
    bad = token[:-3] + ("aaa" if not token.endswith("aaa") else "bbb")
    response = client.get("/auth/me", headers={"Authorization": f"Bearer {bad}"})
    assert response.status_code == 401


def test_expired_token_is_rejected(client):
    user_id = register(client).json()["id"]
    expired = create_access_token(user_id, expires_minutes=-5)
    response = client.get("/auth/me", headers={"Authorization": f"Bearer {expired}"})
    assert response.status_code == 401


def test_token_for_deleted_user_is_rejected(client):
    token = create_access_token("nonexistent-user-id")
    response = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401
