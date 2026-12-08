package ledger

import (
	"errors"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

var ErrUnauthenticated = errors.New("invalid authentication credentials")

type Claims struct {
	Subject  string
	TenantID string
	Role     string
}

// Authenticator verifies the HS256 access tokens issued by core-api.
type Authenticator struct {
	secret []byte
}

func NewAuthenticator(secret string) (*Authenticator, error) {
	if secret == "" {
		return nil, errors.New("HELIOS_JWT_SECRET is required")
	}
	return &Authenticator{secret: []byte(secret)}, nil
}

func (auth *Authenticator) Authenticate(authorization string) (Claims, error) {
	token, found := strings.CutPrefix(authorization, "Bearer ")
	if !found || token == "" {
		return Claims{}, ErrUnauthenticated
	}
	parsed := struct {
		jwt.RegisteredClaims
		TenantID string `json:"tenant_id"`
		Role     string `json:"role"`
	}{}
	_, err := jwt.ParseWithClaims(
		token,
		&parsed,
		func(*jwt.Token) (any, error) { return auth.secret, nil },
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithAudience("helios"),
		jwt.WithExpirationRequired(),
	)
	if err != nil || parsed.Subject == "" || parsed.TenantID == "" || parsed.Role == "" {
		return Claims{}, ErrUnauthenticated
	}
	return Claims{Subject: parsed.Subject, TenantID: parsed.TenantID, Role: parsed.Role}, nil
}
