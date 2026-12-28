package handlers

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mail-control-api/internal/config"
	"mail-control-api/internal/dms"
	"mail-control-api/internal/store"
)

func TestOpsQueueFail2banStatusSSOAndLogStream(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	// Mock Docker exec server returning realistic outputs per command
	var lastCmd []string
	mockDocker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/containers/mailserver/exec":
			var body struct {
				Cmd []string `json:"Cmd"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			lastCmd = body.Cmd
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-ops"})
		case r.Method == http.MethodPost && r.URL.Path == "/exec/exec-ops/start":
			w.WriteHeader(http.StatusOK)
			var payload []byte
			if len(lastCmd) > 0 && lastCmd[0] == "postqueue" {
				payload = []byte("{\"queue_name\":\"deferred\",\"queue_id\":\"A1B2C3D4\",\"sender\":\"a@example.com\"}\n")
			} else if len(lastCmd) > 0 && lastCmd[0] == "pflogsumm" {
				payload = []byte("  42   received\n  40   delivered\n   2   bounced\n")
			} else {
				payload = []byte("Status for the jail: postfix\n")
			}
			var frame bytes.Buffer
			hdr := make([]byte, 8)
			hdr[0] = 1
			binary.BigEndian.PutUint32(hdr[4:8], uint32(len(payload)))
			frame.Write(hdr)
			frame.Write(payload)
			_, _ = w.Write(frame.Bytes())
		case r.Method == http.MethodGet && r.URL.Path == "/exec/exec-ops/json":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]int{"ExitCode": 0})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockDocker.Close()

	execClient, _ := dms.NewExecClient(mockDocker.URL, "mailserver", 5*time.Second)

	logsDir := t.TempDir()
	logSample := "Dec 29 00:10:01 mail postfix/smtpd[12]: connect from client.example.com\nDec 29 00:10:02 mail dovecot: imap-login: alice@example.com\n"
	_ = os.WriteFile(filepath.Join(logsDir, "mail.log"), []byte(logSample), 0o644)

	cfg := &config.Config{
		DMSFQDN:      "mail.example.com",
		DMSLogsDir:   logsDir,
		WebmailURL:   "https://webmail.example.com",
		AdminAPIKey:  "admin-key",
		JWTSecret:    "jwt-secret",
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

	// 1. System status & pflogsumm summary
	if rec := doReq(http.MethodGet, "/api/v1/system/status", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"dms_healthy":true`) {
		t.Fatalf("system status failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/api/v1/system/summary?range=today", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"received":42`) {
		t.Fatalf("system summary failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Postfix Queue list, flush, delete
	if rec := doReq(http.MethodGet, "/api/v1/queue", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"A1B2C3D4"`) {
		t.Fatalf("list queue failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/queue/flush", ""); rec.Code != http.StatusOK {
		t.Fatalf("flush queue failed: %d", rec.Code)
	}
	if rec := doReq(http.MethodDelete, "/api/v1/queue/A1B2C3D4", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("delete queue item failed: %d", rec.Code)
	}

	// 3. Fail2ban status + ban/unban
	if rec := doReq(http.MethodGet, "/api/v1/fail2ban", ""); rec.Code != http.StatusOK {
		t.Fatalf("fail2ban status failed: %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/fail2ban/ban", `{"ip":"198.51.100.7"}`); rec.Code != http.StatusOK {
		t.Fatalf("fail2ban ban failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/fail2ban/ban", `{"ip":"not-an-ip"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad IP, got %d", rec.Code)
	}

	// 4. Webmail SSO launch token
	if rec := doReq(http.MethodPost, "/api/v1/webmail/sso-token", `{"email":"alice@example.com"}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"webmail_url":"https://webmail.example.com/?_user=alice@example.com"`) {
		t.Fatalf("webmail sso failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Filtered SSE Log Stream (non-blocking replay mode)
	recLog := doReq(http.MethodGet, "/api/v1/system/logs/stream?service=dovecot&follow=false", "")
	if recLog.Code != http.StatusOK || !strings.Contains(recLog.Body.String(), "alice@example.com") || strings.Contains(recLog.Body.String(), "postfix/smtpd") {
		t.Fatalf("filtered log stream failed: %d %s", recLog.Code, recLog.Body.String())
	}
}
