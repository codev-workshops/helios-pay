from fastapi import APIRouter, Depends, File, HTTPException, UploadFile

from app.core.deps import Claims, require_role
from app.db.session import SessionLocal
from app.services.bulk_import import MAX_BULK_IMPORT_BYTES, BulkImportError, load_bulk_import

router = APIRouter(prefix="/invoices", tags=["imports"])


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@router.post("/bulk-import")
def bulk_import(
    file: UploadFile = File(...),
    _claims: Claims = Depends(require_role("operator")),
    db=Depends(get_db),
):
    data = file.file.read(MAX_BULK_IMPORT_BYTES + 1)
    if len(data) > MAX_BULK_IMPORT_BYTES:
        raise HTTPException(status_code=413, detail="Bulk import file too large")
    try:
        return {"records": load_bulk_import(data, db)}
    except BulkImportError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
