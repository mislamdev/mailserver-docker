package store

import (
	"context"
	"errors"
	"testing"
)

func TestStoreDomainsAPIKeysAndAudit(t *testing.T) {
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	ctx := context.Background()

	// Domains CRUD
	dom, err := st.CreateDomain(ctx, DomainRecord{
		Domain:       "Example.COM",
		Active:       true,
		MaxMailboxes: 50,
		MaxAliases:   100,
		DefaultQuota: "2G",
		DKIMSelector: "mail",
	})
	if err != nil {
		t.Fatalf("CreateDomain: %v", err)
	}
	if dom.Domain != "example.com" {
		t.Fatalf("expected lowercase domain, got %q", dom.Domain)
	}
	if _, err := st.CreateDomain(ctx, DomainRecord{Domain: "example.com"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate domain, got %v", err)
	}

	got, err := st.GetDomain(ctx, "example.com")
	if err != nil || got.DefaultQuota != "2G" {
		t.Fatalf("GetDomain failed: %+v, err=%v", got, err)
	}

	list, err := st.ListDomains(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListDomains expected 1, got %d, err=%v", len(list), err)
	}

	if err := st.DeleteDomain(ctx, "example.com"); err != nil {
		t.Fatalf("DeleteDomain: %v", err)
	}
	if err := st.DeleteDomain(ctx, "example.com"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// API Keys
	if _, err := st.CreateAPIKey(ctx, "panel", "secret-raw-key", "domain_admin", []string{"example.com"}); err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	rec, err := st.LookupAPIKey(ctx, "secret-raw-key")
	if err != nil || rec.Role != "domain_admin" || len(rec.AllowedDomains) != 1 {
		t.Fatalf("LookupAPIKey failed: %+v, err=%v", rec, err)
	}
	if _, err := st.LookupAPIKey(ctx, "wrong-key"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for wrong key, got %v", err)
	}

	// Audit Logs
	if err := st.InsertAuditLog(ctx, AuditEntry{
		Actor:      "admin-key",
		Role:       "superadmin",
		Action:     "POST",
		Target:     "/api/v1/domains",
		StatusCode: 201,
		IP:         "127.0.0.1",
	}); err != nil {
		t.Fatalf("InsertAuditLog: %v", err)
	}
	logs, err := st.ListAuditLogs(ctx, 10, "admin-key")
	if err != nil || len(logs) != 1 || logs[0].Target != "/api/v1/domains" {
		t.Fatalf("ListAuditLogs unexpected: %+v, err=%v", logs, err)
	}
}
