package handlers

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"mail-control-api/internal/config"
	"mail-control-api/internal/dms"
	"mail-control-api/internal/store"
)

func TestInspectIPPrivateAndInvalid(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	cfg := &config.Config{
		DMSFQDN:      "mail.example.com",
		AdminAPIKey:  "admin-key",
		CORSOrigins:  []string{"*"},
		RateLimitRPS: 100,
	}
	srv := NewServer(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), st, dms.NewConfigFiles(t.TempDir()), nil)

	// Invalid IP -> 400
	reqBad := httptest.NewRequest(http.MethodGet, "/api/v1/fail2ban/inspect/not-an-ip", nil)
	reqBad.Header.Set("X-API-Key", "admin-key")
	recBad := httptest.NewRecorder()
	srv.Router.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid IP, got %d", recBad.Code)
	}

	// Private IP -> 200 with Private / Local Network
	reqPriv := httptest.NewRequest(http.MethodGet, "/api/v1/fail2ban/inspect/192.168.1.10", nil)
	reqPriv.Header.Set("X-API-Key", "admin-key")
	recPriv := httptest.NewRecorder()
	srv.Router.ServeHTTP(recPriv, reqPriv)
	if recPriv.Code != http.StatusOK || !strings.Contains(recPriv.Body.String(), `"is_private":true`) {
		t.Fatalf("expected private IP info, got %d %s", recPriv.Code, recPriv.Body.String())
	}
}
