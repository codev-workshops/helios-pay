import uuid
from typing import TypeVar

from fastapi import HTTPException, status
from sqlalchemy import Select, select
from sqlalchemy.orm import Session

from app.core.deps import Claims

T = TypeVar("T")


def require_tenant(resource: object, claims: Claims) -> None:
    if str(resource.tenant_id) != claims.tenant_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Tenant access denied")


def claims_tenant_id(claims: Claims) -> uuid.UUID:
    try:
        return uuid.UUID(claims.tenant_id)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
        ) from exc


def tenant_scoped(model: type[T], tenant_id: uuid.UUID) -> Select[tuple[T]]:
    return select(model).where(model.tenant_id == tenant_id)


def get_tenant_scoped(
    db: Session, model: type[T], resource_id: uuid.UUID, tenant_id: uuid.UUID
) -> T | None:
    return db.scalar(tenant_scoped(model, tenant_id).where(model.id == resource_id))


def get_owned_or_404(
    db: Session, model: type[T], resource_id: uuid.UUID, claims: Claims, detail: str = "Not found"
) -> T:
    resource = get_tenant_scoped(db, model, resource_id, claims_tenant_id(claims))
    if resource is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=detail)
    return resource
