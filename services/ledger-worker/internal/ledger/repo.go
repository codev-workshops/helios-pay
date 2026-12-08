package ledger

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	_ "github.com/jackc/pgx/v5/stdlib"
)

type PostgresRepo struct {
	db *sql.DB
}

func NewPostgresRepo(databaseURL string) (*PostgresRepo, error) {
	db, err := sql.Open("pgx", postgresDSN(databaseURL))
	if err != nil {
		return nil, err
	}
	return &PostgresRepo{db: db}, nil
}

func (repo *PostgresRepo) WithInvoiceLock(
	ctx context.Context,
	tenantID string,
	invoiceID string,
	fn func(LockedInvoice) error,
) error {
	tx, err := repo.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin refund transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var lockedID string
	err = tx.QueryRowContext(
		ctx,
		"SELECT id FROM invoices WHERE id = $1 AND tenant_id = $2 FOR UPDATE",
		invoiceID,
		tenantID,
	).Scan(&lockedID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInvoiceNotFound
	}
	if err != nil {
		return fmt.Errorf("lock invoice: %w", err)
	}

	if err := fn(&postgresInvoice{tx: tx, tenantID: tenantID, invoiceID: invoiceID}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit refund: %w", err)
	}
	return nil
}

type postgresInvoice struct {
	tx        *sql.Tx
	tenantID  string
	invoiceID string
}

func (invoice *postgresInvoice) CurrentBalance(ctx context.Context) (int64, error) {
	var balance int64
	err := invoice.tx.QueryRowContext(
		ctx,
		`SELECT COALESCE(SUM(CASE WHEN kind = 'refund' THEN -amount_cents ELSE amount_cents END), 0)
		 FROM ledger_entries WHERE invoice_id = $1 AND tenant_id = $2`,
		invoice.invoiceID,
		invoice.tenantID,
	).Scan(&balance)
	if err != nil {
		return 0, fmt.Errorf("read invoice balance: %w", err)
	}
	return balance, nil
}

func (invoice *postgresInvoice) InsertRefund(ctx context.Context, amount, balanceAfter int64) error {
	_, err := invoice.tx.ExecContext(
		ctx,
		`INSERT INTO ledger_entries
			(id, tenant_id, invoice_id, kind, amount_cents, balance_after)
		 VALUES (gen_random_uuid(), $1, $2, 'refund', $3, $4)`,
		invoice.tenantID,
		invoice.invoiceID,
		amount,
		balanceAfter,
	)
	if err != nil {
		return fmt.Errorf("insert refund: %w", err)
	}
	return nil
}
