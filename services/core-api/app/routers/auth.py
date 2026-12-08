import bcrypt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select

from app.core.security import create_access_token
from app.db.session import SessionLocal
from app.models.security import User
from app.schemas.auth import (
    LoginRequest,
    PasswordResetConfirm,
    PasswordResetRequest,
)
from app.services.reset import confirm_reset, request_reset, reset_ip_limiter

router = APIRouter(prefix="/auth", tags=["auth"])


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@router.post("/login")
def login(payload: LoginRequest, db=Depends(get_db)):
    user = db.scalar(select(User).where(User.email == payload.email))
    if user is None or not bcrypt.checkpw(payload.password.encode(), user.password_hash.encode()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    return {"access_token": create_access_token(user)}


@router.post("/password-reset/request")
def password_reset_request(payload: PasswordResetRequest, request: Request, db=Depends(get_db)):
    client_ip = request.client.host if request.client else "unknown"
    if not reset_ip_limiter.allow(client_ip):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Too many reset requests"
        )
    request_reset(db, payload.email)
    return {"status": "ok"}


@router.post("/password-reset/confirm")
def password_reset_confirm(payload: PasswordResetConfirm, db=Depends(get_db)):
    if not confirm_reset(db, payload.token, payload.new_password):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid reset token")
    return {"status": "ok"}
