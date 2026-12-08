package ledger

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"
)

// TestPostgresRepo runs against a real Postgres when LEDGER_TEST_DATABASE_URL is set.
func TestPostgresRepo(t *testing.T) {
	databaseURL := os.Getenv("LEDGER_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("LEDGER_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := sql.Open("pgx", postgresDSN(databaseURL))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := fmt.Sprintf("ledger_test_%d", time.Now().UnixNano())
	statements := []string{
		"CREATE SCHEMA " + schema,
		fmt.Sprintf(`CREATE TABLE %s.tenants (id uuid PRIMARY KEY)`, schema),
		fmt.Sprintf(`CREATE TABLE %s.invoices (id uuid PRIMARY KEY, tenant_id uuid NOT NULL REFERENCES %s.tenants(id))`, schema, schema),
		fmt.Sprintf(`CREATE TABLE %s.ledger_entries (
			id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id uuid NOT NULL REFERENCES %s.tenants(id),
			invoice_id uuid NOT NULL REFERENCES %s.invoices(id),
			kind varchar(16) NOT NULL,
			amount_cents integer NOT NULL,
			balance_after integer NOT NULL)`, schema, schema, schema),
		fmt.Sprintf(`INSERT INTO %s.tenants (id) VALUES ('%s'), ('%s')`, schema, testTenant, otherTenant),
		fmt.Sprintf(`INSERT INTO %s.invoices (id, tenant_id) VALUES ('%s', '%s')`, schema, testInvoice, testTenant),
		fmt.Sprintf(`INSERT INTO %s.ledger_entries (tenant_id, invoice_id, kind, amount_cents, balance_after)
			VALUES ('%s', '%s', 'charge', %d, %d)`, schema, testTenant, testInvoice, testFullBalance, testFullBalance),
	}
	for _, statement := range statements {
		if _, err := admin.ExecContext(ctx, statement); err != nil {
			t.Fatalf("setup %q: %v", statement, err)
		}
	}
	t.Cleanup(func() { _, _ = admin.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE") })

	parsed, err := url.Parse(postgresDSN(databaseURL))
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	repo, err := NewPostgresRepo(parsed.String())
	if err != nil {
		t.Fatal(err)
	}
	service := NewServiceWithRepo(testRedisURL, slowReadRepo{repo})

	if _, err := service.Refund(ctx, otherTenant, testInvoice, 10); !errors.Is(err, ErrInvoiceNotFound) {
		t.Fatalf("expected ErrInvoiceNotFound for another tenant, got %v", err)
	}
	if _, err := service.Refund(ctx, testTenant, testInvoice, -100); !errors.Is(err, ErrInvalidAmount) {
		t.Fatalf("expected ErrInvalidAmount, got %v", err)
	}
	assertParallelFullRefundsSucceedOnce(t, service, testTenant, testInvoice, testFullBalance)
	if _, err := service.Refund(ctx, testTenant, testInvoice, 1); !errors.Is(err, ErrInsufficientBalance) {
		t.Fatalf("expected ErrInsufficientBalance after full refund, got %v", err)
	}

	var refunds, balance int64
	err = admin.QueryRowContext(ctx, fmt.Sprintf(
		`SELECT COUNT(*) FILTER (WHERE kind = 'refund'),
			SUM(CASE WHEN kind = 'refund' THEN -amount_cents ELSE amount_cents END)
		 FROM %s.ledger_entries WHERE invoice_id = $1`, schema), testInvoice).Scan(&refunds, &balance)
	if err != nil {
		t.Fatal(err)
	}
	if refunds != 1 || balance != 0 {
		t.Fatalf("expected one refund and zero balance, got %d refunds and balance %d", refunds, balance)
	}
}

// slowReadRepo widens the window between the balance read and the refund insert so a missing
// lock shows up as a double spend.
type slowReadRepo struct {
	Repo
}

func (repo slowReadRepo) WithInvoiceLock(
	ctx context.Context,
	tenantID string,
	invoiceID string,
	fn func(LockedInvoice) error,
) error {
	return repo.Repo.WithInvoiceLock(ctx, tenantID, invoiceID, func(invoice LockedInvoice) error {
		return fn(slowReadInvoice{invoice})
	})
}

type slowReadInvoice struct {
	LockedInvoice
}

func (invoice slowReadInvoice) CurrentBalance(ctx context.Context) (int64, error) {
	balance, err := invoice.LockedInvoice.CurrentBalance(ctx)
	time.Sleep(50 * time.Millisecond)
	return balance, err
}
