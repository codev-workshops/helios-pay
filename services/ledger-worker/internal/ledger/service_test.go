package ledger

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

const (
	testTenant      = "11111111-1111-1111-1111-111111111111"
	otherTenant     = "22222222-2222-2222-2222-222222222222"
	testInvoice     = "33333333-3333-3333-3333-333333333333"
	unknownInvoice  = "44444444-4444-4444-4444-444444444444"
	testRedisURL    = "redis://localhost:6379/0"
	testFullBalance = int64(100)
)

func TestNewService(t *testing.T) {
	service := NewService(testRedisURL)
	if service.redis == nil {
		t.Fatal("expected Redis client to be initialized")
	}
}

type memoryRepo struct {
	mu       sync.Mutex
	owners   map[string]string
	balances map[string]int64
	refunds  int
}

func newMemoryRepo() *memoryRepo {
	return &memoryRepo{
		owners:   map[string]string{testInvoice: testTenant},
		balances: map[string]int64{testInvoice: testFullBalance},
	}
}

func (repo *memoryRepo) WithInvoiceLock(
	_ context.Context,
	tenantID string,
	invoiceID string,
	fn func(LockedInvoice) error,
) error {
	repo.mu.Lock()
	defer repo.mu.Unlock()
	if repo.owners[invoiceID] != tenantID {
		return ErrInvoiceNotFound
	}
	return fn(&memoryInvoice{repo: repo, invoiceID: invoiceID})
}

type memoryInvoice struct {
	repo      *memoryRepo
	invoiceID string
}

func (invoice *memoryInvoice) CurrentBalance(_ context.Context) (int64, error) {
	time.Sleep(10 * time.Millisecond)
	return invoice.repo.balances[invoice.invoiceID], nil
}

func (invoice *memoryInvoice) InsertRefund(_ context.Context, amount, balanceAfter int64) error {
	invoice.repo.balances[invoice.invoiceID] = balanceAfter
	invoice.repo.refunds++
	return nil
}

func TestRefundRejectsNonPositiveAmounts(t *testing.T) {
	for _, amount := range []int64{0, -1, -100000000} {
		repo := newMemoryRepo()
		service := NewServiceWithRepo(testRedisURL, repo)
		_, err := service.Refund(context.Background(), testTenant, testInvoice, amount)
		if !errors.Is(err, ErrInvalidAmount) {
			t.Fatalf("amount %d: expected ErrInvalidAmount, got %v", amount, err)
		}
		if repo.balances[testInvoice] != testFullBalance || repo.refunds != 0 {
			t.Fatalf("amount %d: ledger changed to %d", amount, repo.balances[testInvoice])
		}
	}
}

func TestRefundRejectsOtherTenantsInvoice(t *testing.T) {
	repo := newMemoryRepo()
	service := NewServiceWithRepo(testRedisURL, repo)
	for _, tenantID := range []string{otherTenant, "", "acme"} {
		_, err := service.Refund(context.Background(), tenantID, testInvoice, 10)
		if !errors.Is(err, ErrInvoiceNotFound) {
			t.Fatalf("tenant %q: expected ErrInvoiceNotFound, got %v", tenantID, err)
		}
	}
	if _, err := service.Refund(context.Background(), testTenant, unknownInvoice, 10); !errors.Is(err, ErrInvoiceNotFound) {
		t.Fatalf("expected ErrInvoiceNotFound for unknown invoice, got %v", err)
	}
	if repo.refunds != 0 {
		t.Fatalf("expected no refunds, got %d", repo.refunds)
	}
}

func TestParallelFullRefundsSucceedExactlyOnce(t *testing.T) {
	repo := newMemoryRepo()
	service := NewServiceWithRepo(testRedisURL, repo)
	assertParallelFullRefundsSucceedOnce(t, service, testTenant, testInvoice, testFullBalance)
	if repo.balances[testInvoice] != 0 || repo.refunds != 1 {
		t.Fatalf("expected one refund and zero balance, got %d refunds and balance %d",
			repo.refunds, repo.balances[testInvoice])
	}
}

func assertParallelFullRefundsSucceedOnce(
	t *testing.T,
	service *Service,
	tenantID string,
	invoiceID string,
	amount int64,
) {
	t.Helper()
	const attempts = 5
	var waitGroup sync.WaitGroup
	errs := make(chan error, attempts)
	for range attempts {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			_, err := service.Refund(context.Background(), tenantID, invoiceID, amount)
			errs <- err
		}()
	}
	waitGroup.Wait()
	close(errs)
	successes := 0
	for err := range errs {
		switch {
		case err == nil:
			successes++
		case !errors.Is(err, ErrInsufficientBalance):
			t.Fatalf("unexpected refund error: %v", err)
		}
	}
	if successes != 1 {
		t.Fatalf("expected exactly one successful refund, got %d", successes)
	}
}
