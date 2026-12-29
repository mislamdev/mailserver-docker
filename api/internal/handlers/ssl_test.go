package handlers

import (
	"encoding/json"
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

func TestSSLStatusGenerateAndUpload(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	sslDir := t.TempDir()
	cfg := &config.Config{
		DMSFQDN:      "mail.saithy.uk",
		SSLDir:       sslDir,
		AdminAPIKey:  "admin-key",
		CORSOrigins:  []string{"*"},
		RateLimitRPS: 100,
	}
	srv := NewServer(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), st, dms.NewConfigFiles(t.TempDir()), nil)

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-API-Key", "admin-key")
		rec := httptest.NewRecorder()
		srv.Router.ServeHTTP(rec, req)
		return rec
	}

	// 1. Initially unconfigured
	rec1 := doReq(http.MethodGet, "/api/v1/system/ssl", "")
	if rec1.Code != http.StatusOK || !strings.Contains(rec1.Body.String(), `"configured":false`) {
		t.Fatalf("expected unconfigured SSL, got %d %s", rec1.Code, rec1.Body.String())
	}

	// 2. Generate self-signed cert
	rec2 := doReq(http.MethodPost, "/api/v1/system/ssl/generate-self-signed", `{"domains":["saithy.uk"],"days":365}`)
	if rec2.Code != http.StatusOK {
		t.Fatalf("generate self-signed failed: %d %s", rec2.Code, rec2.Body.String())
	}
	var stResp sslStatusResponse
	_ = json.Unmarshal(rec2.Body.Bytes(), &stResp)
	if !stResp.Configured || !stResp.KeyMatches || stResp.Subject != "mail.saithy.uk" || len(stResp.SANs) != 2 {
		t.Fatalf("unexpected generated SSL status: %+v", stResp)
	}

	// 3. Reject invalid PEM upload
	rec3 := doReq(http.MethodPost, "/api/v1/system/ssl/upload", `{"fullchain_pem":"bad","privkey_pem":"bad"}`)
	if rec3.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid PEM, got %d", rec3.Code)
	}
}
