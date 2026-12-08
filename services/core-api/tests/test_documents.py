import uuid

import pytest

from app.db.session import SessionLocal
from app.models import Document
from app.services import storage
from tests.conftest import TEST_INVOICE_A, TEST_INVOICE_B, TEST_TENANT_A, TEST_TENANT_B

TEST_DOCUMENT_A = uuid.UUID("00000000-0000-0000-0000-0000000000a4")
TEST_DOCUMENT_B = uuid.UUID("00000000-0000-0000-0000-0000000000b4")


def auth_header(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def documents(tmp_path, monkeypatch):
    root = tmp_path / "uploads"
    (root / "test-acme" / "TEST-A-001").mkdir(parents=True)
    (root / "test-acme" / "TEST-A-001" / "invoice.pdf").write_bytes(b"tenant-a-document")
    (root / "test-globex" / "TEST-B-001").mkdir(parents=True)
    (root / "test-globex" / "TEST-B-001" / "invoice.pdf").write_bytes(b"tenant-b-document")
    (tmp_path / "secret.txt").write_text("outside-storage-root")
    monkeypatch.setattr(storage, "STORAGE_ROOT", root)
    with SessionLocal.begin() as db:
        for document_id, tenant_id, invoice_id, storage_path in [
            (TEST_DOCUMENT_A, TEST_TENANT_A, TEST_INVOICE_A, "test-acme/TEST-A-001"),
            (TEST_DOCUMENT_B, TEST_TENANT_B, TEST_INVOICE_B, "test-globex/TEST-B-001"),
        ]:
            document = db.get(Document, document_id) or Document(id=document_id)
            document.tenant_id = tenant_id
            document.invoice_id = invoice_id
            document.filename = "invoice.pdf"
            document.storage_path = storage_path
            document.content_type = "application/pdf"
            db.add(document)
    return root


def test_download_own_document(client, tenant_a_token, documents):
    response = client.get(
        f"/documents/{TEST_DOCUMENT_A}/download?p=invoice.pdf",
        headers=auth_header(tenant_a_token),
    )
    assert response.status_code == 200
    assert response.content == b"tenant-a-document"


@pytest.mark.parametrize("path", ["/etc/passwd", "/proc/self/environ", "../../x", "../../../secret.txt"])
def test_download_rejects_path_traversal(client, tenant_a_token, documents, path):
    response = client.get(
        f"/documents/{TEST_DOCUMENT_A}/download",
        params={"p": path},
        headers=auth_header(tenant_a_token),
    )
    assert response.status_code == 400


def test_download_enforces_tenant(client, tenant_a_token, documents):
    response = client.get(
        f"/documents/{TEST_DOCUMENT_B}/download?p=invoice.pdf",
        headers=auth_header(tenant_a_token),
    )
    assert response.status_code == 403


def test_download_requires_auth(client, documents):
    response = client.get(f"/documents/{TEST_DOCUMENT_A}/download?p=invoice.pdf")
    assert response.status_code == 401
