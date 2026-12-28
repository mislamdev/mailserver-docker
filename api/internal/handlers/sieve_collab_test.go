package handlers

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mail-control-api/internal/config"
	"mail-control-api/internal/dms"
	"mail-control-api/internal/store"
)

func TestAutoResponderSieveSharesAndMasters(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	mockDocker, _ := newMockExecServer(t)
	defer mockDocker.Close()
	execClient, _ := dms.NewExecClient(mockDocker.URL, "mailserver", 5*time.Second)

	cfg := &config.Config{
		DMSFQDN:      "mail.example.com",
		AdminAPIKey:  "admin-key",
		CORSOrigins:  []string{"*"},
		RateLimitRPS: 100,
	}
	files := dms.NewConfigFiles(t.TempDir())
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := NewServer(cfg, logger, st, files, execClient)

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-API-Key", "admin-key")
		rec := httptest.NewRecorder()
		srv.Router.ServeHTTP(rec, req)
		return rec
	}

	// 1. Enable autoresponder with forward + keep copy
	arBody := `{"enabled":true,"subject":"On Vacation","body":"Back Monday","days":2,"forward_to":"team@example.com","keep_copy":true}`
	if rec := doReq(http.MethodPut, "/api/v1/mailboxes/alice@example.com/autoresponder", arBody); rec.Code != http.StatusOK {
		t.Fatalf("put autoresponder failed: %d %s", rec.Code, rec.Body.String())
	}

	recGet := doReq(http.MethodGet, "/api/v1/mailboxes/alice@example.com/autoresponder", "")
	if recGet.Code != http.StatusOK || !strings.Contains(recGet.Body.String(), `"subject":"On Vacation"`) {
		t.Fatalf("get autoresponder failed: %d %s", recGet.Code, recGet.Body.String())
	}

	// Disable autoresponder -> removes file
	if rec := doReq(http.MethodPut, "/api/v1/mailboxes/alice@example.com/autoresponder", `{"enabled":false}`); rec.Code != http.StatusOK {
		t.Fatalf("disable autoresponder failed: %d", rec.Code)
	}

	// 2. Global Sieve before rule
	if rec := doReq(http.MethodPut, "/api/v1/sieve/global/before", `{"script":"require [\"fileinto\"];\n"}`); rec.Code != http.StatusOK {
		t.Fatalf("put global sieve failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/api/v1/sieve/global/before", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "fileinto") {
		t.Fatalf("get global sieve failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Shared mailbox add
	if rec := doReq(http.MethodPost, "/api/v1/shares", `{"owner":"alice@example.com","mailbox":"INBOX","user":"bob@example.com","rights":["lookup","read"]}`); rec.Code != http.StatusCreated {
		t.Fatalf("add share failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Dovecot master add
	if rec := doReq(http.MethodPost, "/api/v1/dovecot-masters", `{"username":"masteradmin","password":"VeryStrongMasterPassword123"}`); rec.Code != http.StatusCreated {
		t.Fatalf("add master failed: %d %s", rec.Code, rec.Body.String())
	}
}
