import yaml
from sqlalchemy.orm import Session

MAX_BULK_IMPORT_BYTES = 5 * 1024 * 1024


class BulkImportError(ValueError):
    pass


def load_bulk_import(data: bytes, db: Session) -> int:
    try:
        records = yaml.safe_load(data)
    except yaml.YAMLError as exc:
        raise BulkImportError("Invalid bulk import file") from exc
    if not isinstance(records, list):
        return 0
    return len(records)
