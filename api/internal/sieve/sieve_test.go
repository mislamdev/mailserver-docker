package sieve

import (
	"strings"
	"testing"
)

func TestBuildAndParseAutoResponder(t *testing.T) {
	cfg := AutoResponderConfig{
		Enabled:   true,
		Subject:   `Out of "Office"`,
		Body:      "I am away.\nBack soon.",
		Days:      3,
		StartDate: "2026-12-28",
		EndDate:   "2027-01-05",
		ForwardTo: "backup@example.com",
		KeepCopy:  true,
	}

	script, err := BuildAutoResponderScript("alice@example.com", cfg)
	if err != nil {
		t.Fatalf("BuildAutoResponderScript: %v", err)
	}
	if !strings.Contains(script, `require ["vacation", "date", "relational", "copy"];`) {
		t.Fatalf("missing require header:\n%s", script)
	}
	if !strings.Contains(script, `redirect :copy "backup@example.com";`) {
		t.Fatalf("missing redirect :copy:\n%s", script)
	}
	if !strings.Contains(script, `:subject "Out of \"Office\""`) {
		t.Fatalf("subject escaping failed:\n%s", script)
	}

	parsed := ParseAutoResponderScript(script)
	if !parsed.Enabled || parsed.Days != 3 || parsed.Subject != cfg.Subject || parsed.ForwardTo != "backup@example.com" {
		t.Fatalf("round-trip mismatch: %+v", parsed)
	}

	// Invalid date range
	bad := cfg
	bad.StartDate = "2027-01-10"
	if _, err := BuildAutoResponderScript("alice@example.com", bad); err == nil {
		t.Fatal("expected error when end_date < start_date")
	}
}
