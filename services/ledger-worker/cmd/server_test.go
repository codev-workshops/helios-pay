package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Cognition-Partner-Workshops/helios-pay-demo/services/ledger-worker/internal/ledger"
)

const (
	testSecret  = "test-secret"
	tenantA     = "11111111-1111-1111-1111-111111111111"
	tenantB     = "22222222-2222-2222-2222-222222222222"
	invoiceOfA  = "33333333-3333-3333-3333-333333333333"
	startAmount = int64(1000)
)

type fakeRepo struct {
	mu      sync.Mutex
	balance int64
}

func (repo *fakeRepo) WithInvoiceLock(
	_ context.Context,
	tenantID string,
	invoiceID string,
	fn func(ledger.LockedInvoice) error,
) error {
	repo.mu.Lock()
	defer repo.mu.Unlock()
	if tenantID != tenantA || invoiceID != invoiceOfA {
		return ledger.ErrInvoiceNotFound
	}
	return fn(repo)
}

func (repo *fakeRepo) CurrentBalance(context.Context) (int64, error) { return repo.balance, nil }

func (repo *fakeRepo) InsertRefund(_ context.Context, _ int64, balanceAfter int64) error {
	repo.balance = balanceAfter
	return nil
}

func signToken(t *testing.T, method jwt.SigningMethod, key any, claims jwt.MapClaims) string {
	t.Helper()
	token, err := jwt.NewWithClaims(method, claims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func userClaims(tenantID, role string) jwt.MapClaims {
	return jwt.MapClaims{
		"sub":       "user-1",
		"tenant_id": tenantID,
		"role":      role,
		"aud":       "helios",
		"exp":       time.Now().Add(time.Hour).Unix(),
	}
}

func TestRefundEndpoint(t *testing.T) {
	operatorA := signToken(t, jwt.SigningMethodHS256, []byte(testSecret), userClaims(tenantA, "operator"))
	operatorB := signToken(t, jwt.SigningMethodHS256, []byte(testSecret), userClaims(tenantB, "operator"))
	viewerA := signToken(t, jwt.SigningMethodHS256, []byte(testSecret), userClaims(tenantA, "viewer"))
	forged := signToken(t, jwt.SigningMethodHS256, []byte("wrong-secret"), userClaims(tenantA, "operator"))
	unsigned := signToken(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, userClaims(tenantA, "operator"))
	expiredClaims := userClaims(tenantA, "operator")
	expiredClaims["exp"] = time.Now().Add(-time.Hour).Unix()
	expired := signToken(t, jwt.SigningMethodHS256, []byte(testSecret), expiredClaims)

	cases := []struct {
		name          string
		authorization string
		body          string
		wantStatus    int
		wantBalance   int64
	}{
		{"no credentials", "", `{"invoice_id":"` + invoiceOfA + `","amount_cents":10}`, http.StatusUnauthorized, startAmount},
		{"wrong secret", "Bearer " + forged, `{"invoice_id":"` + invoiceOfA + `","amount_cents":10}`, http.StatusUnauthorized, startAmount},
		{"alg none", "Bearer " + unsigned, `{"invoice_id":"` + invoiceOfA + `","amount_cents":10}`, http.StatusUnauthorized, startAmount},
		{"expired", "Bearer " + expired, `{"invoice_id":"` + invoiceOfA + `","amount_cents":10}`, http.StatusUnauthorized, startAmount},
		{"viewer role", "Bearer " + viewerA, `{"invoice_id":"` + invoiceOfA + `","amount_cents":10}`, http.StatusForbidden, startAmount},
		{"other tenant", "Bearer " + operatorB, `{"invoice_id":"` + invoiceOfA + `","amount_cents":10}`, http.StatusNotFound, startAmount},
		{"negative amount", "Bearer " + operatorA, `{"invoice_id":"` + invoiceOfA + `","amount_cents":-100000000}`, http.StatusBadRequest, startAmount},
		{"zero amount", "Bearer " + operatorA, `{"invoice_id":"` + invoiceOfA + `","amount_cents":0}`, http.StatusBadRequest, startAmount},
		{"over balance", "Bearer " + operatorA, `{"invoice_id":"` + invoiceOfA + `","amount_cents":1001}`, http.StatusConflict, startAmount},
		{"valid refund", "Bearer " + operatorA, `{"invoice_id":"` + invoiceOfA + `","amount_cents":10}`, http.StatusOK, startAmount - 10},
	}
	auth, err := ledger.NewAuthenticator(testSecret)
	if err != nil {
		t.Fatal(err)
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			repo := &fakeRepo{balance: startAmount}
			handler := newHandler(ledger.NewServiceWithRepo("redis://localhost:6379/0", repo), auth)
			request := httptest.NewRequest(http.MethodPost, "/refunds", strings.NewReader(testCase.body))
			if testCase.authorization != "" {
				request.Header.Set("Authorization", testCase.authorization)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != testCase.wantStatus {
				t.Fatalf("expected status %d, got %d: %s", testCase.wantStatus, recorder.Code, recorder.Body.String())
			}
			if repo.balance != testCase.wantBalance {
				t.Fatalf("expected balance %d, got %d", testCase.wantBalance, repo.balance)
			}
		})
	}
}

func TestNewAuthenticatorRequiresSecret(t *testing.T) {
	if _, err := ledger.NewAuthenticator(""); err == nil {
		t.Fatal("expected an error for an empty secret")
	}
}
