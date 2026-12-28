package handlers

import (
	"bytes"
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

func TestDomainCRUDDNSAndAutoconfig(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	cfg := &config.Config{
		DMSFQDN:        "mail.example.com",
		ServerPublicIP: "203.0.113.10",
		AdminAPIKey:    "admin-key",
		CORSOrigins:    []string{"*"},
		RateLimitRPS:   100,
	}
	files := dms.NewConfigFiles(t.TempDir())
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := NewServer(cfg, logger, st, files, nil)

	// 1. Create domain
	createBody := `{"domain":"example.com","max_mailboxes":10,"default_quota":"2G","generate_dkim":false}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/domains", strings.NewReader(createBody))
	req.Header.Set("X-API-Key", "admin-key")
	rec := httptest.NewRecorder()
	srv.Router.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Get DNS records
	reqDNS := httptest.NewRequest(http.MethodGet, "/api/v1/domains/example.com/dns", nil)
	reqDNS.Header.Set("X-API-Key", "admin-key")
	recDNS := httptest.NewRecorder()
	srv.Router.ServeHTTP(recDNS, reqDNS)
	if recDNS.Code != http.StatusOK {
		t.Fatalf("expected 200 on DNS, got %d", recDNS.Code)
	}
	var dnsPayload struct {
		Records []map[string]any `json:"records"`
	}
	if err := json.Unmarshal(recDNS.Body.Bytes(), &dnsPayload); err != nil || len(dnsPayload.Records) < 6 {
		t.Fatalf("unexpected DNS payload: %s", recDNS.Body.String())
	}

	// 3. Safe delete protection when mailbox exists
	_ = files.AtomicWriteFile("postfix-accounts.cf", []byte("alice@example.com|{SHA512-CRYPT}$6$x\n"), 0o640)
	reqDel := httptest.NewRequest(http.MethodDelete, "/api/v1/domains/example.com", nil)
	reqDel.Header.Set("X-API-Key", "admin-key")
	recDel := httptest.NewRecorder()
	srv.Router.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusConflict {
		t.Fatalf("expected 409 when mailbox exists, got %d", recDel.Code)
	}

	// Force delete -> 204
	reqForceDel := httptest.NewRequest(http.MethodDelete, "/api/v1/domains/example.com?force=true", nil)
	reqForceDel.Header.Set("X-API-Key", "admin-key")
	recForceDel := httptest.NewRecorder()
	srv.Router.ServeHTTP(recForceDel, reqForceDel)
	if recForceDel.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on force delete, got %d", recForceDel.Code)
	}

	// 4. MTA-STS, Mozilla Autoconfig, Microsoft Autodiscover, Apple mobileconfig
	recSTS := httptest.NewRecorder()
	srv.Router.ServeHTTP(recSTS, httptest.NewRequest(http.MethodGet, "/.well-known/mta-sts.txt", nil))
	if recSTS.Code != http.StatusOK || !strings.Contains(recSTS.Body.String(), "mx: mail.example.com") {
		t.Fatalf("unexpected mta-sts: %d %s", recSTS.Code, recSTS.Body.String())
	}

	recAuto := httptest.NewRecorder()
	srv.Router.ServeHTTP(recAuto, httptest.NewRequest(http.MethodGet, "/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=alice@example.com", nil))
	if recAuto.Code != http.StatusOK || !strings.Contains(recAuto.Body.String(), "<hostname>mail.example.com</hostname>") {
		t.Fatalf("unexpected autoconfig: %d %s", recAuto.Code, recAuto.Body.String())
	}

	adReq := httptest.NewRequest(http.MethodPost, "/autodiscover/autodiscover.xml", bytes.NewBufferString(`<Autodiscover><Request><EMailAddress>alice@example.com</EMailAddress></Request></Autodiscover>`))
	recAD := httptest.NewRecorder()
	srv.Router.ServeHTTP(recAD, adReq)
	if recAD.Code != http.StatusOK || !strings.Contains(recAD.Body.String(), "<LoginName>alice@example.com</LoginName>") {
		t.Fatalf("unexpected autodiscover: %d %s", recAD.Code, recAD.Body.String())
	}

	mcReq := httptest.NewRequest(http.MethodGet, "/api/v1/mailboxes/alice@example.com/mobileconfig", nil)
	mcReq.Header.Set("X-API-Key", "admin-key")
	recMC := httptest.NewRecorder()
	srv.Router.ServeHTTP(recMC, mcReq)
	if recMC.Code != http.StatusOK || !strings.Contains(recMC.Body.String(), "com.apple.mail.managed") {
		t.Fatalf("unexpected mobileconfig: %d", recMC.Code)
	}
}
