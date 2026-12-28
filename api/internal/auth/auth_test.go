package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"mail-control-api/internal/store"
)

func TestJWTSignVerifyAndExpiry(t *testing.T) {
	secret := "test-jwt-secret"
	tok, err := SignJWT(Claims{
		Subject:        "admin@example.com",
		Role:           RoleSuperAdmin,
		AllowedDomains: []string{"example.com"},
		ExpiresAt:      time.Now().Add(time.Hour).Unix(),
	}, secret)
	if err != nil {
		t.Fatalf("SignJWT: %v", err)
	}

	claims, err := VerifyJWT(tok, secret)
	if err != nil {
		t.Fatalf("VerifyJWT: %v", err)
	}
	if claims.Subject != "admin@example.com" || claims.Role != RoleSuperAdmin {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	if _, err := VerifyJWT(tok, "wrong-secret"); err == nil {
		t.Fatal("expected error with wrong secret")
	}

	expiredTok, _ := SignJWT(Claims{
		Subject:   "user@example.com",
		Role:      RoleMailboxUser,
		ExpiresAt: time.Now().Add(-time.Minute).Unix(),
	}, secret)
	if _, err := VerifyJWT(expiredTok, secret); err != ErrExpiredToken {
		t.Fatalf("expected ErrExpiredToken, got %v", err)
	}
}

func TestAuthRBACAndAuditMiddleware(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	authn := &Authenticator{
		AdminAPIKey: "top-secret-key",
		JWTSecret:   "jwt-secret",
		Store:       st,
	}

	handler := authn.Authenticate(
		AuditMiddleware(st)(
			RequireRoles(RoleSuperAdmin)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusCreated)
			})),
		),
	)

	// Missing auth -> 401
	req := httptest.NewRequest(http.MethodPost, "/api/v1/domains", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// Wrong role via JWT -> 403
	userTok, _ := SignJWT(Claims{Subject: "u@e.com", Role: RoleMailboxUser, ExpiresAt: time.Now().Add(time.Hour).Unix()}, "jwt-secret")
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/domains", nil)
	req2.Header.Set("Authorization", "Bearer "+userTok)
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec2.Code)
	}

	// Valid Admin API Key -> 201 + audit entry recorded
	req3 := httptest.NewRequest(http.MethodPost, "/api/v1/domains", nil)
	req3.Header.Set("X-API-Key", "top-secret-key")
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", rec3.Code)
	}

	entries, err := st.ListAuditLogs(context.Background(), 10, "")
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected 2 audit entries (403 + 201), got %d (err=%v)", len(entries), err)
	}
}
