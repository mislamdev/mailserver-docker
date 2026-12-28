package dns

import (
	"context"
	"net"
	"testing"

	"mail-control-api/internal/dms"
)

type mockResolver struct {
	mx   map[string][]*net.MX
	txt  map[string][]string
	host map[string][]string
	addr map[string][]string
}

func (m *mockResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	return m.mx[name], nil
}
func (m *mockResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	return m.txt[name], nil
}
func (m *mockResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	return m.host[host], nil
}
func (m *mockResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	return m.addr[addr], nil
}

func TestReadDKIMPublicKey(t *testing.T) {
	cf := dms.NewConfigFiles(t.TempDir())
	bindFmt := `mail._domainkey IN TXT ( "v=DKIM1; k=rsa; " "p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A" ) ;`
	if err := cf.AtomicWriteFile("rspamd/dkim/example.com-mail.public.txt", []byte(bindFmt), 0o644); err != nil {
		t.Fatalf("write dkim: %v", err)
	}

	got, err := ReadDKIMPublicKey(cf, "example.com", "mail")
	if err != nil {
		t.Fatalf("ReadDKIMPublicKey: %v", err)
	}
	want := "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestVerifyRecordsPassAndFail(t *testing.T) {
	dkim := "v=DKIM1; k=rsa; p=ABC123"
	res := &mockResolver{
		host: map[string][]string{"mail.example.com": {"203.0.113.10"}},
		mx:   map[string][]*net.MX{"example.com": {{Host: "mail.example.com.", Pref: 10}}},
		addr: map[string][]string{"203.0.113.10": {"mail.example.com."}},
		txt: map[string][]string{
			"example.com":               {"v=spf1 mx a:mail.example.com ip4:203.0.113.10 ~all"},
			"mail._domainkey.example.com": {dkim},
			"_dmarc.example.com":        {"v=DMARC1; p=quarantine"},
			"_mta-sts.example.com":      {"v=STSv1; id=2026122801"},
			"_smtp._tls.example.com":    {"v=TLSRPTv1; rua=mailto:postmaster@example.com"},
		},
	}

	report := VerifyRecords(context.Background(), res, "example.com", "mail.example.com", "203.0.113.10", "mail", dkim)
	if report.OverallStatus != "PASS" {
		t.Fatalf("expected PASS, got %s: %+v", report.OverallStatus, report.Results)
	}

	// Remove MX -> should FAIL
	res.mx = map[string][]*net.MX{}
	report2 := VerifyRecords(context.Background(), res, "example.com", "mail.example.com", "203.0.113.10", "mail", dkim)
	if report2.OverallStatus != "FAIL" {
		t.Fatalf("expected FAIL when MX is missing, got %s", report2.OverallStatus)
	}
}
