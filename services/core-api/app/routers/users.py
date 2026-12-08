import uuid

from fastapi import APIRouter, Body, Depends, HTTPException, status
from sqlalchemy.exc import IntegrityError

from app.core.deps import Claims, get_current_claims, require_role
from app.db.session import SessionLocal
from app.models.security import User
from app.schemas.user import UserOut, UserRoleUpdate, UserUpdate
from app.services.authz import require_tenant

router = APIRouter(prefix="/users", tags=["users"])


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _parse_user_id(user_id: str, claims: Claims) -> uuid.UUID:
    if user_id == "me":
        return uuid.UUID(claims.sub)
    try:
        return uuid.UUID(user_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail="User not found") from exc


def _commit(db, user: User) -> User:
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already in use") from exc
    db.refresh(user)
    return user


@router.get("/me", response_model=UserOut)
def get_me(claims: Claims = Depends(get_current_claims), db=Depends(get_db)):
    user = db.get(User, uuid.UUID(claims.sub))
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    return user


@router.patch("/{user_id}", response_model=UserOut)
def update_user(
    user_id: str,
    payload: UserUpdate = Body(...),
    claims: Claims = Depends(get_current_claims),
    db=Depends(get_db),
):
    target_id = _parse_user_id(user_id, claims)
    if str(target_id) != claims.sub and claims.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role")
    user = db.get(User, target_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    require_tenant(user, claims)
    for key, value in payload.model_dump(exclude_unset=True, exclude_none=True).items():
        setattr(user, key, value)
    return _commit(db, user)


@router.patch("/{user_id}/role", response_model=UserOut)
def update_user_role(
    user_id: str,
    payload: UserRoleUpdate = Body(...),
    claims: Claims = Depends(require_role("admin")),
    db=Depends(get_db),
):
    user = db.get(User, _parse_user_id(user_id, claims))
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    require_tenant(user, claims)
    user.role = payload.role
    return _commit(db, user)
