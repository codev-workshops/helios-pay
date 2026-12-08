from app.core.security import create_access_token
from app.models import User
from tests.conftest import TEST_TENANT_A, TEST_USER_A


def operator_header():
    token = create_access_token(User(id=TEST_USER_A, tenant_id=TEST_TENANT_A, role="operator"))
    return {"Authorization": f"Bearer {token}"}


def upload(client, content: bytes):
    return client.post(
        "/invoices/bulk-import",
        headers=operator_header(),
        files={"file": ("import.yaml", content, "application/x-yaml")},
    )


def test_bulk_import_counts_records(client):
    response = upload(client, b"- number: INV-1\n- number: INV-2\n")
    assert response.status_code == 200
    assert response.json() == {"records": 2}


def test_bulk_import_rejects_python_object_tags(client, tmp_path):
    marker = tmp_path / "pwned"
    payload = f'!!python/object/apply:os.system ["touch {marker}"]\n'.encode()
    response = upload(client, payload)
    assert not marker.exists()
    assert response.status_code == 400


def test_bulk_import_rejects_oversized_upload(client):
    from app.services.bulk_import import MAX_BULK_IMPORT_BYTES

    response = upload(client, b"#" * (MAX_BULK_IMPORT_BYTES + 1))
    assert response.status_code == 413
