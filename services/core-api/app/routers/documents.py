import uuid
from fastapi import APIRouter, Depends
from fastapi.responses import FileResponse

from app.core.deps import Claims, get_current_claims
from app.db.session import SessionLocal
from app.models.billing import Invoice
from app.models.documents import Document
from app.services.authz import claims_tenant_id, get_owned_or_404, tenant_scoped
from app.services.storage import resolve_path

router = APIRouter(tags=["documents"])


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@router.get("/invoices/{invoice_id}/documents")
def list_documents(
    invoice_id: uuid.UUID,
    claims: Claims = Depends(get_current_claims),
    db=Depends(get_db),
):
    get_owned_or_404(db, Invoice, invoice_id, claims, "Invoice not found")
    query = tenant_scoped(Document, claims_tenant_id(claims)).where(
        Document.invoice_id == invoice_id
    )
    return db.scalars(query).all()


@router.get("/documents/{document_id}/download")
def download_document(
    document_id: uuid.UUID,
    p: str = "",
    claims: Claims = Depends(get_current_claims),
    db=Depends(get_db),
):
    document = get_owned_or_404(db, Document, document_id, claims, "Document not found")
    path = resolve_path(document.storage_path, p)
    return FileResponse(path, filename=document.filename, media_type=document.content_type)
