package handlers

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"mail-control-api/internal/config"
	"mail-control-api/internal/dms"
	"mail-control-api/internal/store"
)

func newMockExecServer(t *testing.T) (*httptest.Server, *[][]string) {
	t.Helper()
	var mu sync.Mutex
	var cmds [][]string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/containers/mailserver/exec":
			var body struct {
				Cmd []string `json:"Cmd"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			cmds = append(cmds, body.Cmd)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-ok"})
		case r.Method == http.MethodPost && r.URL.Path == "/exec/exec-ok/start":
			w.WriteHeader(http.StatusOK)
			payload := []byte("Quota name Type Value Limit %\nUser quota STORAGE 512 2097152 0\n")
			var frame bytes.Buffer
			hdr := make([]byte, 8)
			hdr[0] = 1
			binary.BigEndian.PutUint32(hdr[4:8], uint32(len(payload)))
			frame.Write(hdr)
			frame.Write(payload)
			_, _ = w.Write(frame.Bytes())
		case r.Method == http.MethodGet && r.URL.Path == "/exec/exec-ok/json":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]int{"ExitCode": 0})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	return srv, &cmds
}

func TestMailboxesAliasesCatchAllSendersAndRelays(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	mockDocker, cmds := newMockExecServer(t)
	defer mockDocker.Close()

	execClient, err := dms.NewExecClient(mockDocker.URL, "mailserver", 5*time.Second)
	if err != nil {
		t.Fatalf("NewExecClient: %v", err)
	}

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

	// 1. Create mailbox
	if rec := doReq(http.MethodPost, "/api/v1/mailboxes", `{"email":"alice@example.com","password":"SuperSecret123","quota":"2G"}`); rec.Code != http.StatusCreated {
		t.Fatalf("create mailbox: %d %s", rec.Code, rec.Body.String())
	}

	// Seed postfix-accounts.cf & verify GET mailbox + live quota parse
	_ = files.AtomicWriteFile("postfix-accounts.cf", []byte("alice@example.com|{SHA512-CRYPT}$6$x\n"), 0o640)
	_ = files.AtomicWriteFile("dovecot-quotas.cf", []byte("alice@example.com:2G\n"), 0o640)

	recGet := doReq(http.MethodGet, "/api/v1/mailboxes/alice@example.com", "")
	if recGet.Code != http.StatusOK || !strings.Contains(recGet.Body.String(), `"quota_used_bytes":524288`) {
		t.Fatalf("get mailbox failed: %d %s", recGet.Code, recGet.Body.String())
	}

	// 2. Restrict send & receive
	if rec := doReq(http.MethodPut, "/api/v1/mailboxes/alice@example.com/restrictions", `{"send_blocked":true,"receive_blocked":false}`); rec.Code != http.StatusOK {
		t.Fatalf("restrictions failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Catch-all set & verify in postfix-virtual.cf
	if rec := doReq(http.MethodPut, "/api/v1/domains/example.com/catchall", `{"destination":"alice@example.com"}`); rec.Code != http.StatusOK {
		t.Fatalf("catchall set failed: %d %s", rec.Code, rec.Body.String())
	}
	aliases, _ := files.ListAliases()
	if len(aliases) != 1 || !aliases[0].IsCatchAll || aliases[0].Source != "@example.com" {
		t.Fatalf("unexpected catchall aliases: %+v", aliases)
	}

	// 4. Send-as mapping
	if rec := doReq(http.MethodPost, "/api/v1/senders", `{"sender":"sales@example.com","login":"alice@example.com"}`); rec.Code != http.StatusCreated {
		t.Fatalf("add sender failed: %d %s", rec.Code, rec.Body.String())
	}
	senders, _ := files.ListSenders()
	if len(senders) != 1 || senders[0].Sender != "sales@example.com" {
		t.Fatalf("unexpected senders: %+v", senders)
	}

	// 5. Regexp alias
	if rec := doReq(http.MethodPost, "/api/v1/aliases/regexp", `{"pattern":"/^support-.*@example\\.com$/","destination":"alice@example.com"}`); rec.Code != http.StatusCreated {
		t.Fatalf("add regexp failed: %d %s", rec.Code, rec.Body.String())
	}

	// 6. External SMTP relay
	if rec := doReq(http.MethodPost, "/api/v1/relays", `{"domain":"example.com","host":"email-smtp.us-east-1.amazonaws.com","port":587,"username":"AKIA","password":"SECRET"}`); rec.Code != http.StatusCreated {
		t.Fatalf("add relay failed: %d %s", rec.Code, rec.Body.String())
	}

	// 7. Regression: percent-encoded %40 email in password update & non-interactive delete (-n / -y)
	if rec := doReq(http.MethodPatch, "/api/v1/mailboxes/alice%40example.com/password", `{"password":"NewStrongPassword999"}`); rec.Code != http.StatusOK {
		t.Fatalf("percent-encoded password update failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodDelete, "/api/v1/mailboxes/alice%40example.com", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("percent-encoded mailbox delete failed: %d %s", rec.Code, rec.Body.String())
	}

	// Verify last exec command passed `-n` so delmailuser never blocks waiting for interactive prompt
	lastCmd := (*cmds)[len(*cmds)-1]
	if strings.Join(lastCmd, " ") != "setup email del -n alice@example.com" {
		t.Fatalf("expected non-interactive 'setup email del -n alice@example.com', got %v", lastCmd)
	}

	if len(*cmds) < 7 {
		t.Fatalf("expected at least 7 DMS exec commands, got %d", len(*cmds))
	}

	// 8. Saved reusable destination addresses CRUD
	if rec := doReq(http.MethodPost, "/api/v1/destinations", `{"email":"ops@gmail.com","label":"Ops Gmail"}`); rec.Code != http.StatusCreated {
		t.Fatalf("create destination failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/api/v1/destinations", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ops@gmail.com") {
		t.Fatalf("list destinations failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodDelete, "/api/v1/destinations/1", ""); rec.Code != http.StatusNoContent {
		t.Fatalf("delete destination failed: %d", rec.Code)
	}
}
