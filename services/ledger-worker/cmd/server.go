package main

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"

	"github.com/Cognition-Partner-Workshops/helios-pay-demo/services/ledger-worker/internal/ledger"
)

const maxRefundBodyBytes = 4096

var refundRoles = map[string]bool{"operator": true, "admin": true}

func main() {
	auth, err := ledger.NewAuthenticator(os.Getenv("HELIOS_JWT_SECRET"))
	if err != nil {
		log.Fatal(err)
	}
	service := ledger.NewService(os.Getenv("REDIS_URL"))
	log.Println("ledger-worker listening on :8090")
	log.Fatal(http.ListenAndServe(":8090", newHandler(service, auth)))
}

func newHandler(service *ledger.Service, auth *ledger.Authenticator) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(map[string]string{"status": "ok", "service": "ledger-worker"})
	})
	mux.HandleFunc("/refunds", func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			http.Error(response, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		claims, err := auth.Authenticate(request.Header.Get("Authorization"))
		if err != nil {
			http.Error(response, "authentication required", http.StatusUnauthorized)
			return
		}
		if !refundRoles[claims.Role] {
			http.Error(response, "insufficient role", http.StatusForbidden)
			return
		}
		var payload struct {
			InvoiceID   string `json:"invoice_id"`
			AmountCents int64  `json:"amount_cents"`
		}
		request.Body = http.MaxBytesReader(response, request.Body, maxRefundBodyBytes)
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			http.Error(response, "invalid request", http.StatusBadRequest)
			return
		}
		balanceAfter, err := service.Refund(
			request.Context(),
			claims.TenantID,
			payload.InvoiceID,
			payload.AmountCents,
		)
		switch {
		case errors.Is(err, ledger.ErrInvalidAmount):
			http.Error(response, err.Error(), http.StatusBadRequest)
			return
		case errors.Is(err, ledger.ErrInvoiceNotFound):
			http.Error(response, err.Error(), http.StatusNotFound)
			return
		case errors.Is(err, ledger.ErrInsufficientBalance):
			http.Error(response, err.Error(), http.StatusConflict)
			return
		case err != nil:
			log.Printf("refund failed: %v", err)
			http.Error(response, "refund failed", http.StatusInternalServerError)
			return
		}
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(map[string]any{
			"status":        "refunded",
			"balance_after": balanceAfter,
		})
	})
	return mux
}
