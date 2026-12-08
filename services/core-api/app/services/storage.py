import os
from pathlib import Path, PurePosixPath, PureWindowsPath
from zipfile import ZipFile, ZipInfo

STORAGE_ROOT = Path(os.getenv("HELIOS_STORAGE_ROOT", "uploads"))

MAX_ARCHIVE_ENTRIES = 1000
MAX_ENTRY_BYTES = 50 * 1024 * 1024
MAX_ARCHIVE_BYTES = 200 * 1024 * 1024
_CHUNK_SIZE = 64 * 1024


class UnsafeArchiveError(ValueError):
    pass


def _safe_target(base: Path, member: ZipInfo) -> Path:
    name = member.filename
    if not name or "\x00" in name:
        raise UnsafeArchiveError("Archive entry has an invalid name")
    if (
        PurePosixPath(name).is_absolute()
        or PureWindowsPath(name).is_absolute()
        or PureWindowsPath(name).drive
    ):
        raise UnsafeArchiveError(f"Absolute archive entry path is not allowed: {name!r}")
    if ".." in PurePosixPath(name.replace("\\", "/")).parts:
        raise UnsafeArchiveError(f"Archive entry escapes the upload folder: {name!r}")
    target = base.joinpath(name).resolve()
    if target != base and not target.is_relative_to(base):
        raise UnsafeArchiveError(f"Archive entry escapes the upload folder: {name!r}")
    return target


def extract_zip(archive: ZipFile, base_dir: Path = STORAGE_ROOT) -> list[str]:
    members = archive.infolist()
    if len(members) > MAX_ARCHIVE_ENTRIES:
        raise UnsafeArchiveError("Archive has too many entries")

    base = base_dir.resolve()
    planned: list[tuple[ZipInfo, Path]] = []
    declared_total = 0
    for member in members:
        target = _safe_target(base, member)
        if not member.is_dir():
            if member.file_size > MAX_ENTRY_BYTES:
                raise UnsafeArchiveError(f"Archive entry is too large: {member.filename!r}")
            declared_total += member.file_size
            if declared_total > MAX_ARCHIVE_BYTES:
                raise UnsafeArchiveError("Archive is too large when extracted")
        planned.append((member, target))

    base.mkdir(parents=True, exist_ok=True)
    extracted: list[str] = []
    written_total = 0
    for member, target in planned:
        if member.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        # Re-check after creating parents in case an existing symlink redirects the path.
        if not target.resolve().is_relative_to(base):
            raise UnsafeArchiveError(f"Archive entry escapes the upload folder: {member.filename!r}")
        written = 0
        with archive.open(member) as source, open(target, "wb") as destination:
            while chunk := source.read(_CHUNK_SIZE):
                written += len(chunk)
                written_total += len(chunk)
                if written > MAX_ENTRY_BYTES or written_total > MAX_ARCHIVE_BYTES:
                    destination.close()
                    target.unlink(missing_ok=True)
                    raise UnsafeArchiveError("Archive is too large when extracted")
                destination.write(chunk)
        extracted.append(member.filename)
    return extracted


def resolve_path(storage_path: str, path: str = "", base_dir: Path = STORAGE_ROOT) -> str:
    return os.path.join(str(base_dir), storage_path, path)
