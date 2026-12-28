package tests

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mail-control-api/internal/config"
	"mail-control-api/internal/dms"
	"mail-control-api/internal/handlers"
	"mail-control-api/internal/store"
)

type e2eResolver struct{}

func (e2eResolver) LookupMX(_ context.Context, _ string) ([]*net.MX, error) {
	return []*net.MX{{Host: "mail.acme.test.", Pref: 10}}, nil
}
func (e2eResolver) LookupHost(_ context.Context, _ string) ([]string, error) {
	return []string{"203.0.113.50"}, nil
}
func (e2eResolver) LookupAddr(_ context.Context, _ string) ([]string, error) {
	return []string{"mail.acme.test."}, nil
}
func (e2eResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	switch name {
	case "acme.test":
		return []string{"v=spf1 mx a:mail.acme.test ip4:203.0.113.50 ~all"}, nil
	case "mail._domainkey.acme.test":
		return []string{"v=DKIM1; k=rsa; p=E2ETESTKEY"}, nil
	case "_dmarc.acme.test":
		return []string{"v=DMARC1; p=quarantine"}, nil
	case "_mta-sts.acme.test":
		return []string{"v=STSv1; id=2026122901"}, nil
	case "_smtp._tls.acme.test":
		return []string{"v=TLSRPTv1; rua=mailto:postmaster@acme.test"}, nil
	default:
		return nil, nil
	}
}

func TestEndToEndHostingLifecycle(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	files := dms.NewConfigFiles(t.TempDir())

	// Stateful mock Docker Socket Proxy simulating DMS `setup` mutations on files
	mockDocker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/containers/mailserver/exec":
			var body struct {
				Cmd []string `json:"Cmd"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			// Simulate DMS side-effects on the shared config volume
			if len(body.Cmd) >= 4 && body.Cmd[0] == "setup" && body.Cmd[1] == "config" && body.Cmd[2] == "dkim" {
				_ = files.AtomicWriteFile("rspamd/dkim/acme.test-mail.public.txt",
					[]byte(`mail._domainkey IN TXT ( "v=DKIM1; k=rsa; " "p=E2ETESTKEY" ) ;`), 0o644)
			} else if len(body.Cmd) >= 4 && body.Cmd[0] == "setup" && body.Cmd[1] == "email" && body.Cmd[2] == "add" {
				_ = files.AtomicWriteFile("postfix-accounts.cf", []byte(body.Cmd[3]+"|{SHA512-CRYPT}$6$mock\n"), 0o640)
			} else if len(body.Cmd) >= 5 && body.Cmd[0] == "setup" && body.Cmd[1] == "quota" && body.Cmd[2] == "set" {
				_ = files.AtomicWriteFile("dovecot-quotas.cf", []byte(body.Cmd[3]+":"+body.Cmd[4]+"\n"), 0o640)
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "e2e-exec"})
		case r.Method == http.MethodPost && r.URL.Path == "/exec/e2e-exec/start":
			w.WriteHeader(http.StatusOK)
			payload := []byte("OK\n")
			var frame bytes.Buffer
			hdr := make([]byte, 8)
			hdr[0] = 1
			binary.BigEndian.PutUint32(hdr[4:8], uint32(len(payload)))
			frame.Write(hdr)
			frame.Write(payload)
			_, _ = w.Write(frame.Bytes())
		case r.Method == http.MethodGet && r.URL.Path == "/exec/e2e-exec/json":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]int{"ExitCode": 0})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockDocker.Close()

	execClient, _ := dms.NewExecClient(mockDocker.URL, "mailserver", 5*time.Second)
	cfg := &config.Config{
		DMSFQDN:        "mail.acme.test",
		ServerPublicIP: "203.0.113.50",
		WebmailURL:     "https://webmail.acme.test",
		AdminAPIKey:    "e2e-admin-key",
		JWTSecret:      "e2e-jwt-secret",
		CORSOrigins:    []string{"*"},
		RateLimitRPS:   200,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := handlers.NewServer(cfg, logger, st, files, execClient)
	srv.Resolver = e2eResolver{}

	call := func(method, path, body string, wantCode int) string {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-API-Key", "e2e-admin-key")
		rec := httptest.NewRecorder()
		srv.Router.ServeHTTP(rec, req)
		if rec.Code != wantCode {
			t.Fatalf("%s %s: got %d, want %d; body=%s", method, path, rec.Code, wantCode, rec.Body.String())
		}
		return rec.Body.String()
	}

	// 1. Domain creation + automatic DKIM key generation
	call(http.MethodPost, "/api/v1/domains", `{"domain":"acme.test","max_mailboxes":5,"default_quota":"2G"}`, http.StatusCreated)

	// 2. DNS generation & live verification -> PASS
	dnsBody := call(http.MethodGet, "/api/v1/domains/acme.test/dns", "", http.StatusOK)
	if !strings.Contains(dnsBody, "v=DKIM1; k=rsa; p=E2ETESTKEY") {
		t.Fatalf("expected generated DKIM key in DNS response: %s", dnsBody)
	}
	verifyBody := call(http.MethodPost, "/api/v1/domains/acme.test/dns/verify", "", http.StatusOK)
	if !strings.Contains(verifyBody, `"overall_status":"PASS"`) {
		t.Fatalf("expected DNS PASS, got: %s", verifyBody)
	}

	// 3. Create mailbox, set quota, add alias & catch-all
	call(http.MethodPost, "/api/v1/mailboxes", `{"email":"ceo@acme.test","password":"StrongPassword123"}`, http.StatusCreated)
	call(http.MethodPut, "/api/v1/mailboxes/ceo@acme.test/quota", `{"quota":"5G"}`, http.StatusOK)
	call(http.MethodPost, "/api/v1/aliases", `{"source":"info@acme.test","destinations":["ceo@acme.test"]}`, http.StatusCreated)
	call(http.MethodPut, "/api/v1/domains/acme.test/catchall", `{"destination":"ceo@acme.test"}`, http.StatusOK)

	// 4. Enable vacation auto-responder with keep-copy forward
	call(http.MethodPut, "/api/v1/mailboxes/ceo@acme.test/autoresponder",
		`{"enabled":true,"subject":"Away","body":"Back soon","days":1,"forward_to":"assistant@acme.test","keep_copy":true}`, http.StatusOK)

	// 5. Share mailbox + generate Webmail SSO token
	call(http.MethodPost, "/api/v1/shares",
		`{"owner":"ceo@acme.test","mailbox":"INBOX","user":"assistant@acme.test","rights":["lookup","read"]}`, http.StatusCreated)
	ssoBody := call(http.MethodPost, "/api/v1/webmail/sso-token", `{"email":"ceo@acme.test"}`, http.StatusOK)
	if !strings.Contains(ssoBody, "https://webmail.acme.test/?_user=ceo@acme.test") {
		t.Fatalf("unexpected SSO body: %s", ssoBody)
	}

	// 6. Verify audit trail recorded all mutating calls
	auditBody := call(http.MethodGet, "/api/v1/audit-logs?limit=50", "", http.StatusOK)
	if !strings.Contains(auditBody, `"/api/v1/domains"`) || !strings.Contains(auditBody, `"/api/v1/mailboxes"`) {
		t.Fatalf("expected audit logs for mutations: %s", auditBody)
	}

	// 7. Safe delete protection blocks deleting active domain unless ?force=true
	call(http.MethodDelete, "/api/v1/domains/acme.test", "", http.StatusConflict)
	call(http.MethodDelete, "/api/v1/domains/acme.test?force=true", "", http.StatusNoContent)
}
