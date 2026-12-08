from sqlalchemy import text

INVOICE_SORT_COLUMNS = {
    "number": "number",
    "customer_name": "customer_name",
    "amount_cents": "amount_cents",
    "currency": "currency",
    "status": "status",
    "created_at": "created_at",
}
SORT_DIRECTIONS = {"ASC": "ASC", "DESC": "DESC"}


def invoice_search_statement(sort: str, direction: str):
    column = INVOICE_SORT_COLUMNS.get(sort)
    order = SORT_DIRECTIONS.get(direction.upper())
    if column is None or order is None:
        raise ValueError("Unsupported sort or direction")
    return text(
        "SELECT id, tenant_id, number, customer_name, amount_cents, currency, status, "
        "memo_html, created_at FROM invoices "
        "WHERE tenant_id = :tenant_id AND (number ILIKE :q OR customer_name ILIKE :q) "
        f"ORDER BY {column} {order}"
    )
