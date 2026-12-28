package dms

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestValidators(t *testing.T) {
	if err := ValidateDomain("example.com"); err != nil {
		t.Fatalf("expected valid domain, got %v", err)
	}
	if err := ValidateDomain("bad domain;rm -rf"); err == nil {
		t.Fatal("expected invalid domain error")
	}
	if err := ValidateEmail("alice+tag@mail.example.com"); err != nil {
		t.Fatalf("expected valid email, got %v", err)
	}
	if err := ValidateEmail("alice@example.com\nEvil"); err == nil {
		t.Fatal("expected newline injection rejected")
	}
	if err := ValidateQuota("2G"); err != nil {
		t.Fatalf("expected valid quota, got %v", err)
	}
	if err := ValidateQuota("2G;id"); err == nil {
		t.Fatal("expected invalid quota error")
	}
	if err := ValidateSelector("mail2026"); err != nil {
		t.Fatalf("expected valid selector, got %v", err)
	}
	if err := ValidateIPOrCIDR("192.0.2.0/24"); err != nil {
		t.Fatalf("expected valid CIDR, got %v", err)
	}
}

func TestConfigFilesAtomicWriteAndParsers(t *testing.T) {
	dir := t.TempDir()
	cf := NewConfigFiles(dir)

	if _, err := cf.ResolvePath("../etc/passwd"); err == nil {
		t.Fatal("expected path traversal rejection")
	}

	err := cf.WithLock(context.Background(), func() error {
		if err := cf.AtomicWriteFile("postfix-accounts.cf", []byte("alice@example.com|{SHA512-CRYPT}$6$hash\n"), 0o640); err != nil {
			return err
		}
		if err := cf.AtomicWriteFile("postfix-virtual.cf", []byte("sales@example.com alice@example.com,bob@example.com\n@example.com alice@example.com\n"), 0o640); err != nil {
			return err
		}
		return cf.AtomicWriteFile("dovecot-quotas.cf", []byte("alice@example.com:2G\n"), 0o640)
	})
	if err != nil {
		t.Fatalf("WithLock/AtomicWriteFile: %v", err)
	}

	accounts, err := cf.ListAccounts()
	if err != nil || len(accounts) != 1 || accounts[0].Email != "alice@example.com" {
		t.Fatalf("ListAccounts unexpected: %+v, err=%v", accounts, err)
	}

	aliases, err := cf.ListAliases()
	if err != nil || len(aliases) != 2 || !aliases[1].IsCatchAll || len(aliases[0].Destinations) != 2 {
		t.Fatalf("ListAliases unexpected: %+v, err=%v", aliases, err)
	}

	quotas, err := cf.ListQuotas()
	if err != nil || quotas["alice@example.com"] != "2G" {
		t.Fatalf("ListQuotas unexpected: %+v, err=%v", quotas, err)
	}
}

func TestExecClientMockDockerProxy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/containers/mailserver/exec":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-123"})
		case r.Method == http.MethodPost && r.URL.Path == "/exec/exec-123/start":
			w.WriteHeader(http.StatusOK)
			payload := []byte("postfix RUNNING pid 42, uptime 1:00:00\ndovecot RUNNING pid 43, uptime 1:00:00\n")
			var frame bytes.Buffer
			header := make([]byte, 8)
			header[0] = 1 // stdout
			binary.BigEndian.PutUint32(header[4:8], uint32(len(payload)))
			frame.Write(header)
			frame.Write(payload)
			_, _ = w.Write(frame.Bytes())
		case r.Method == http.MethodGet && r.URL.Path == "/exec/exec-123/json":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]int{"ExitCode": 0})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := NewExecClient(srv.URL, "mailserver", 5*time.Second)
	if err != nil {
		t.Fatalf("NewExecClient: %v", err)
	}

	services, err := client.SupervisorStatus(context.Background())
	if err != nil {
		t.Fatalf("SupervisorStatus: %v", err)
	}
	if len(services) != 2 || services[0].Name != "postfix" || services[0].State != "RUNNING" {
		t.Fatalf("unexpected services: %+v", services)
	}
}
