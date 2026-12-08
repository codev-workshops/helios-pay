import pytest
from sqlalchemy import select

from app.db.session import SessionLocal
from app.models.security import PasswordResetToken
from app.services import reset
from tests.conftest import TEST_USER_A

KNOWN_EMAIL = "viewer@test-acme.example"


def clear_rate_limits():
    for name in ("reset_ip_limiter", "reset_email_limiter"):
        limiter = getattr(reset, name, None)
        if limiter is not None:
            limiter.reset()


@pytest.fixture(autouse=True)
def reset_state(monkeypatch):
    clear_rate_limits()
    sent = []
    monkeypatch.setattr(
        reset, "send_reset_email", lambda email, token: sent.append((email, token)), raising=False
    )
    yield sent
    clear_rate_limits()


def test_reset_request_response_never_contains_token(client):
    known = client.post("/auth/password-reset/request", json={"email": KNOWN_EMAIL})
    unknown = client.post("/auth/password-reset/request", json={"email": "nobody@nowhere.example"})
    assert known.status_code == unknown.status_code == 200
    assert known.json() == unknown.json() == {"status": "ok"}


def test_reset_token_is_delivered_out_of_band_and_stored_hashed(client, reset_state):
    client.post("/auth/password-reset/request", json={"email": KNOWN_EMAIL})
    client.post("/auth/password-reset/request", json={"email": KNOWN_EMAIL})
    assert [email for email, _ in reset_state] == [KNOWN_EMAIL, KNOWN_EMAIL]
    first, second = (token for _, token in reset_state)
    assert first != second
    with SessionLocal() as db:
        stored = set(
            db.scalars(
                select(PasswordResetToken.token).where(PasswordResetToken.user_id == TEST_USER_A)
            )
        )
    assert first not in stored
    assert reset.hash_reset_token(first) in stored

    confirm = client.post(
        "/auth/password-reset/confirm",
        json={"token": first, "new_password": "Password123!"},
    )
    assert confirm.status_code == 200
    reuse = client.post(
        "/auth/password-reset/confirm",
        json={"token": first, "new_password": "Password123!"},
    )
    assert reuse.status_code == 400


def test_reset_request_is_rate_limited(client):
    statuses = [
        client.post(
            "/auth/password-reset/request", json={"email": f"user{i}@nowhere.example"}
        ).status_code
        for i in range(50)
    ]
    assert 429 in statuses
    assert statuses[0] == 200
