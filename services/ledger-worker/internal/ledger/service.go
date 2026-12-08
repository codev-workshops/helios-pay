package ledger

import (
	"context"
	"errors"
	"os"
	"regexp"
	"strings"

	"github.com/redis/go-redis/v9"
)

var (
	ErrInsufficientBalance = errors.New("insufficient balance")
	ErrInvalidAmount       = errors.New("refund amount must be positive")
	ErrInvoiceNotFound     = errors.New("invoice not found")
)

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// LockedInvoice is an invoice held under an exclusive lock for the duration of WithInvoiceLock.
type LockedInvoice interface {
	CurrentBalance(ctx context.Context) (int64, error)
	InsertRefund(ctx context.Context, amount, balanceAfter int64) error
}

type Repo interface {
	// WithInvoiceLock runs fn atomically while holding an exclusive lock on the invoice owned by
	// tenantID. It returns ErrInvoiceNotFound when the tenant does not own the invoice.
	WithInvoiceLock(ctx context.Context, tenantID, invoiceID string, fn func(LockedInvoice) error) error
}

type Service struct {
	redis *redis.Client
	repo  Repo
}

func NewService(redisURL string) *Service {
	options, err := redis.ParseURL(redisURL)
	if err != nil {
		options = &redis.Options{Addr: "redis:6379"}
	}
	var repo Repo
	if databaseURL := os.Getenv("DATABASE_URL"); databaseURL != "" {
		repo, _ = NewPostgresRepo(databaseURL)
	}
	return &Service{redis: redis.NewClient(options), repo: repo}
}

func NewServiceWithRepo(redisURL string, repo Repo) *Service {
	service := NewService(redisURL)
	service.repo = repo
	return service
}

func (service *Service) Refund(ctx context.Context, tenantID, invoiceID string, amount int64) (int64, error) {
	if amount <= 0 {
		return 0, ErrInvalidAmount
	}
	if !uuidPattern.MatchString(tenantID) || !uuidPattern.MatchString(invoiceID) {
		return 0, ErrInvoiceNotFound
	}
	if service.repo == nil {
		return 0, errors.New("ledger repository is not configured")
	}
	var balanceAfter int64
	err := service.repo.WithInvoiceLock(ctx, tenantID, invoiceID, func(invoice LockedInvoice) error {
		balance, err := invoice.CurrentBalance(ctx)
		if err != nil {
			return err
		}
		if balance < amount {
			return ErrInsufficientBalance
		}
		balanceAfter = balance - amount
		return invoice.InsertRefund(ctx, amount, balanceAfter)
	})
	if err != nil {
		return 0, err
	}
	return balanceAfter, nil
}

func postgresDSN(databaseURL string) string {
	return strings.Replace(databaseURL, "postgresql+psycopg://", "postgres://", 1)
}
