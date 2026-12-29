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

func TestEmbeddedWebAdminPanelServedAlongsideAPI(t *testing.T) {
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

	// Root serves embedded HTML panel
	recHTML := httptest.NewRecorder()
	srv.Router.ServeHTTP(recHTML, httptest.NewRequest(http.MethodGet, "/", nil))
	if recHTML.Code != http.StatusOK || !strings.Contains(recHTML.Body.String(), "<title>Mail Control Panel</title>") {
		t.Fatalf("expected embedded panel HTML at /, got %d", recHTML.Code)
	}

	// CSS & JS assets served cleanly
	recCSS := httptest.NewRecorder()
	srv.Router.ServeHTTP(recCSS, httptest.NewRequest(http.MethodGet, "/styles.css", nil))
	if recCSS.Code != http.StatusOK || !strings.Contains(recCSS.Body.String(), "--accent:") {
		t.Fatalf("expected styles.css, got %d", recCSS.Code)
	}

	recJS := httptest.NewRecorder()
	srv.Router.ServeHTTP(recJS, httptest.NewRequest(http.MethodGet, "/app.js", nil))
	if recJS.Code != http.StatusOK || !strings.Contains(recJS.Body.String(), "/api/v1") {
		t.Fatalf("expected app.js, got %d", recJS.Code)
	}

	// API routes remain unaffected
	recAPI := httptest.NewRecorder()
	srv.Router.ServeHTTP(recAPI, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	if recAPI.Code != http.StatusOK || !strings.Contains(recAPI.Body.String(), `"status":"ok"`) {
		t.Fatalf("expected /api/v1/health unaffected, got %d", recAPI.Code)
	}
}
