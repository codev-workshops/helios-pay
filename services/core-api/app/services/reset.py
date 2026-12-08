import hashlib
import logging
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

import bcrypt
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.security import PasswordResetToken, User

logger = logging.getLogger(__name__)

RESET_TOKEN_TTL = timedelta(hours=1)


def hash_reset_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def send_reset_email(email: str, token: str) -> None:
    # Hand-off point for the outbound mail provider; the token must never be logged.
    logger.info("Password reset email dispatched")


class RateLimiter:
    def __init__(self, max_requests: int, window_seconds: float):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] >= self.window_seconds:
                hits.popleft()
            if len(hits) >= self.max_requests:
                return False
            hits.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


reset_ip_limiter = RateLimiter(max_requests=10, window_seconds=15 * 60)
reset_email_limiter = RateLimiter(max_requests=3, window_seconds=60 * 60)


def request_reset(db: Session, email: str) -> None:
    if not reset_email_limiter.allow(email.strip().lower()):
        return
    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        return
    token = secrets.token_urlsafe(32)
    db.add(
        PasswordResetToken(
            user_id=user.id,
            token=hash_reset_token(token),
            expires_at=datetime.now(timezone.utc) + RESET_TOKEN_TTL,
        )
    )
    db.commit()
    send_reset_email(user.email, token)


def confirm_reset(db: Session, token: str, new_password: str) -> bool:
    reset = db.scalar(
        select(PasswordResetToken).where(
            PasswordResetToken.token == hash_reset_token(token),
            PasswordResetToken.used.is_(False),
        )
    )
    if reset is None or reset.expires_at < datetime.now(timezone.utc):
        return False
    user = db.get(User, reset.user_id)
    if user is None:
        return False
    user.password_hash = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt()).decode()
    reset.used = True
    db.commit()
    return True
