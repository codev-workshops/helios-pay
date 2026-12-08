from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict

Role = Literal["admin", "operator", "viewer"]


class UserUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str | None = None


class UserRoleUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Role


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    tenant_id: UUID
    email: str
    role: str
