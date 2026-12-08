import ipaddress
import re
import socket

from fastapi import APIRouter, Depends
from pydantic import BaseModel, field_validator

from app.core.deps import Claims, require_role

router = APIRouter(prefix="/diagnostics", tags=["diagnostics"])

HOSTNAME_PATTERN = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$"
)


class ConnectivityRequest(BaseModel):
    host: str

    @field_validator("host")
    @classmethod
    def validate_host(cls, value: str) -> str:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass
        if not HOSTNAME_PATTERN.fullmatch(value):
            raise ValueError("host must be a valid hostname or IP address")
        return value


@router.post("/connectivity")
def check_connectivity(
    payload: ConnectivityRequest,
    _claims: Claims = Depends(require_role("admin")),
):
    # Check partner host reachability before webhook dispatch.
    try:
        results = socket.getaddrinfo(payload.host, None)
    except (socket.gaierror, UnicodeError):
        return {"host": payload.host, "resolved": False, "addresses": []}
    addresses = sorted({result[4][0] for result in results})
    return {"host": payload.host, "resolved": True, "addresses": addresses}
