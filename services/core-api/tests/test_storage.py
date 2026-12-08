import io
from types import SimpleNamespace
from zipfile import ZIP_DEFLATED, ZipFile

import pytest

from app.core.security import create_access_token
from app.services import storage
from app.services.storage import UnsafeArchiveError, extract_zip
from tests.conftest import TEST_INVOICE_A, TEST_TENANT_A, TEST_USER_A


def make_zip(entries: dict[str, bytes]) -> io.BytesIO:
    buffer = io.BytesIO()
    with ZipFile(buffer, "w", ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    buffer.seek(0)
    return buffer


def test_extract_zip_writes_safe_entries(tmp_path):
    base = tmp_path / "uploads" / "invoice"
    with ZipFile(make_zip({"statement.csv": b"a,b", "nested/notes.txt": b"hi"})) as archive:
        assert extract_zip(archive, base_dir=base) == ["statement.csv", "nested/notes.txt"]
    assert (base / "statement.csv").read_bytes() == b"a,b"
    assert (base / "nested" / "notes.txt").read_bytes() == b"hi"


@pytest.mark.parametrize(
    "name",
    ["../x", "../../outside.txt", "nested/../../x", "..\\x", "/tmp/evil.pth", "C:/evil.txt"],
)
def test_extract_zip_rejects_path_traversal(tmp_path, name):
    base = tmp_path / "uploads" / "invoice"
    with ZipFile(make_zip({"ok.txt": b"ok", name: b"pwned"})) as archive:
        with pytest.raises(UnsafeArchiveError):
            extract_zip(archive, base_dir=base)
    written = [p for p in tmp_path.rglob("*") if p.is_file()]
    assert written == []


def test_extract_zip_rejects_symlinked_parent(tmp_path):
    base = tmp_path / "uploads"
    outside = tmp_path / "outside"
    base.mkdir()
    outside.mkdir()
    (base / "link").symlink_to(outside, target_is_directory=True)
    with ZipFile(make_zip({"link/x.txt": b"pwned"})) as archive:
        with pytest.raises(UnsafeArchiveError):
            extract_zip(archive, base_dir=base)
    assert not (outside / "x.txt").exists()


def test_extract_zip_caps_entry_count(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "MAX_ARCHIVE_ENTRIES", 2)
    with ZipFile(make_zip({"a": b"1", "b": b"2", "c": b"3"})) as archive:
        with pytest.raises(UnsafeArchiveError):
            extract_zip(archive, base_dir=tmp_path / "uploads")


def test_extract_zip_caps_uncompressed_size(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "MAX_ENTRY_BYTES", 1024)
    with ZipFile(make_zip({"bomb.bin": b"\0" * 4096})) as archive:
        with pytest.raises(UnsafeArchiveError):
            extract_zip(archive, base_dir=tmp_path / "uploads")
    assert not any(p.is_file() for p in tmp_path.rglob("*"))


def test_upload_statement_rejects_zip_slip(client, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    token = create_access_token(
        SimpleNamespace(id=TEST_USER_A, tenant_id=TEST_TENANT_A, role="operator")
    )
    response = client.post(
        f"/invoices/{TEST_INVOICE_A}/statements",
        headers={"Authorization": f"Bearer {token}"},
        files={"file": ("statement.zip", make_zip({"../x": b"pwned"}), "application/zip")},
    )
    assert response.status_code == 400
    assert not (tmp_path / "uploads" / "x").exists()
    assert not any(p.is_file() for p in tmp_path.rglob("*"))
