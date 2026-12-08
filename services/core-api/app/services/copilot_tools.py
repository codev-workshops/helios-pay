from uuid import UUID

from sqlalchemy.orm import Session

from app.models.billing import Invoice
from app.services.authz import get_tenant_scoped


def lookup_invoice(db: Session, invoice_id: UUID, tenant_id: UUID) -> Invoice | None:
    return get_tenant_scoped(db, Invoice, invoice_id, tenant_id)
