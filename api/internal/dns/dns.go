package dns

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"mail-control-api/internal/dms"
)

// Record represents a DNS record that a domain owner should add at their DNS provider.
type Record struct {
	Purpose  string `json:"purpose"`
	Type     string `json:"type"`
	Host     string `json:"host"`
	Value    string `json:"value"`
	Priority *int   `json:"priority,omitempty"`
	TTL      int    `json:"ttl"`
	Required bool   `json:"required"`
}

// VerifyResult represents the live DNS verification result for one expected record.
type VerifyResult struct {
	Purpose  string   `json:"purpose"`
	Type     string   `json:"type"`
	Host     string   `json:"host"`
	Expected string   `json:"expected"`
	Actual   []string `json:"actual"`
	Status   string   `json:"status"` // PASS, WARN, MISSING, MISMATCH
	Hint     string   `json:"hint,omitempty"`
}

// VerifyReport aggregates all DNS checks for a domain.
type VerifyReport struct {
	Domain        string         `json:"domain"`
	OverallStatus string         `json:"overall_status"` // PASS, WARN, FAIL
	CheckedAt     time.Time      `json:"checked_at"`
	Results       []VerifyResult `json:"results"`
}

// Resolver abstracts DNS queries so live lookups can be mocked in unit tests.
type Resolver interface {
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

// DefaultResolver returns Go's standard net.Resolver.
func DefaultResolver() Resolver {
	return net.DefaultResolver
}

var quotedChunkRe = regexp.MustCompile(`"([^"]*)"`)

// ReadDKIMPublicKey reads a DMS Rspamd DKIM public key file and returns the clean TXT value
// (`v=DKIM1; k=...; p=...`). Returns ("", nil) if no key has been generated yet.
func ReadDKIMPublicKey(files *dms.ConfigFiles, domain, selector string) (string, error) {
	if selector == "" {
		selector = "mail"
	}
	base := filepath.Join("rspamd", "dkim", fmt.Sprintf("%s-%s", strings.ToLower(domain), selector))

	// Prefer .public.dns.txt if present, otherwise parse BIND-formatted .public.txt
	for _, suffix := range []string{".public.dns.txt", ".public.txt"} {
		fullPath, err := files.ResolvePath(base + suffix)
		if err != nil {
			return "", err
		}
		raw, err := os.ReadFile(fullPath)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		if parsed := parseDKIMTxt(string(raw)); parsed != "" {
			return parsed, nil
		}
	}
	return "", nil
}

func parseDKIMTxt(raw string) string {
	matches := quotedChunkRe.FindAllStringSubmatch(raw, -1)
	if len(matches) > 0 {
		var sb strings.Builder
		for _, m := range matches {
			sb.WriteString(m[1])
		}
		return strings.TrimSpace(sb.String())
	}
	trimmed := strings.TrimSpace(raw)
	if strings.Contains(trimmed, "v=DKIM1") {
		if idx := strings.Index(trimmed, "v=DKIM1"); idx >= 0 {
			return strings.Trim(trimmed[idx:], " \t\r\n\";()")
		}
	}
	return ""
}

// GenerateRecords builds all required and recommended DNS records for a managed domain.
func GenerateRecords(domain, mailFQDN, publicIP, dkimSelector, dkimValue string) []Record {
	domain = strings.ToLower(strings.TrimSpace(domain))
	mailFQDN = strings.ToLower(strings.TrimSpace(mailFQDN))
	if dkimSelector == "" {
		dkimSelector = "mail"
	}

	mxPriority := 10
	records := make([]Record, 0, 10)

	if publicIP != "" {
		recType := "A"
		if ip := net.ParseIP(publicIP); ip != nil && ip.To4() == nil {
			recType = "AAAA"
		}
		records = append(records, Record{
			Purpose:  "Mail Server Host",
			Type:     recType,
			Host:     mailFQDN,
			Value:    publicIP,
			TTL:      3600,
			Required: true,
		})
	}

	records = append(records, Record{
		Purpose:  "MX",
		Type:     "MX",
		Host:     domain,
		Value:    mailFQDN + ".",
		Priority: &mxPriority,
		TTL:      3600,
		Required: true,
	})

	spfVal := fmt.Sprintf("v=spf1 mx a:%s", mailFQDN)
	if publicIP != "" {
		if ip := net.ParseIP(publicIP); ip != nil && ip.To4() == nil {
			spfVal += fmt.Sprintf(" ip6:%s", publicIP)
		} else {
			spfVal += fmt.Sprintf(" ip4:%s", publicIP)
		}
	}
	spfVal += " ~all"

	records = append(records, Record{
		Purpose:  "SPF",
		Type:     "TXT",
		Host:     domain,
		Value:    spfVal,
		TTL:      3600,
		Required: true,
	})

	dkimVal := dkimValue
	if dkimVal == "" {
		dkimVal = "(not generated yet — call POST /api/v1/domains/" + domain + "/dkim/generate)"
	}
	records = append(records, Record{
		Purpose:  "DKIM",
		Type:     "TXT",
		Host:     fmt.Sprintf("%s._domainkey.%s", dkimSelector, domain),
		Value:    dkimVal,
		TTL:      3600,
		Required: true,
	})

	records = append(records, Record{
		Purpose:  "DMARC",
		Type:     "TXT",
		Host:     "_dmarc." + domain,
		Value:    fmt.Sprintf("v=DMARC1; p=quarantine; rua=mailto:postmaster@%s; sp=quarantine; adkim=r; aspf=r", domain),
		TTL:      3600,
		Required: true,
	})

	if publicIP != "" {
		records = append(records, Record{
			Purpose:  "PTR (Reverse DNS)",
			Type:     "PTR",
			Host:     publicIP,
			Value:    mailFQDN + ".",
			TTL:      3600,
			Required: true,
		})
	}

	records = append(records,
		Record{
			Purpose:  "MTA-STS Policy ID",
			Type:     "TXT",
			Host:     "_mta-sts." + domain,
			Value:    "v=STSv1; id=2026122801",
			TTL:      3600,
			Required: false,
		},
		Record{
			Purpose:  "TLS-RPT",
			Type:     "TXT",
			Host:     "_smtp._tls." + domain,
			Value:    fmt.Sprintf("v=TLSRPTv1; rua=mailto:postmaster@%s", domain),
			TTL:      3600,
			Required: false,
		},
		Record{
			Purpose:  "Autoconfig (Thunderbird/Apple)",
			Type:     "CNAME",
			Host:     "autoconfig." + domain,
			Value:    mailFQDN + ".",
			TTL:      3600,
			Required: false,
		},
		Record{
			Purpose:  "Autodiscover (Outlook)",
			Type:     "CNAME",
			Host:     "autodiscover." + domain,
			Value:    mailFQDN + ".",
			TTL:      3600,
			Required: false,
		},
	)

	return records
}

// VerifyRecords performs live DNS lookups against expected records for a domain.
func VerifyRecords(ctx context.Context, resolver Resolver, domain, mailFQDN, publicIP, dkimSelector, dkimValue string) VerifyReport {
	if resolver == nil {
		resolver = DefaultResolver()
	}
	expected := GenerateRecords(domain, mailFQDN, publicIP, dkimSelector, dkimValue)
	results := make([]VerifyResult, 0, len(expected))

	hasFail := false
	hasWarn := false

	for _, rec := range expected {
		if rec.Type == "CNAME" {
			continue
		}
		res := verifySingle(ctx, resolver, rec)
		results = append(results, res)

		if res.Status == "MISSING" || res.Status == "MISMATCH" {
			if rec.Required {
				hasFail = true
			} else {
				hasWarn = true
			}
		} else if res.Status == "WARN" {
			hasWarn = true
		}
	}

	overall := "PASS"
	if hasFail {
		overall = "FAIL"
	} else if hasWarn {
		overall = "WARN"
	}

	return VerifyReport{
		Domain:        strings.ToLower(domain),
		OverallStatus: overall,
		CheckedAt:     time.Now().UTC(),
		Results:       results,
	}
}

func verifySingle(ctx context.Context, resolver Resolver, rec Record) VerifyResult {
	out := VerifyResult{
		Purpose:  rec.Purpose,
		Type:     rec.Type,
		Host:     rec.Host,
		Expected: rec.Value,
		Actual:   []string{},
	}

	switch rec.Type {
	case "A", "AAAA":
		addrs, err := resolver.LookupHost(ctx, rec.Host)
		if err != nil || len(addrs) == 0 {
			out.Status = "MISSING"
			out.Hint = fmt.Sprintf("Add %s record for %s pointing to %s", rec.Type, rec.Host, rec.Value)
			return out
		}
		out.Actual = addrs
		for _, a := range addrs {
			if strings.EqualFold(a, rec.Value) {
				out.Status = "PASS"
				return out
			}
		}
		out.Status = "MISMATCH"
		out.Hint = fmt.Sprintf("Update %s record for %s to %s", rec.Type, rec.Host, rec.Value)

	case "MX":
		mxs, err := resolver.LookupMX(ctx, rec.Host)
		if err != nil || len(mxs) == 0 {
			out.Status = "MISSING"
			out.Hint = fmt.Sprintf("Add MX record for %s pointing to %s", rec.Host, rec.Value)
			return out
		}
		expectedHost := strings.TrimSuffix(strings.ToLower(rec.Value), ".")
		for _, mx := range mxs {
			out.Actual = append(out.Actual, fmt.Sprintf("%d %s", mx.Pref, mx.Host))
			if strings.TrimSuffix(strings.ToLower(mx.Host), ".") == expectedHost {
				out.Status = "PASS"
			}
		}
		if out.Status != "PASS" {
			out.Status = "MISMATCH"
			out.Hint = fmt.Sprintf("MX record does not include %s", rec.Value)
		}

	case "PTR":
		names, err := resolver.LookupAddr(ctx, rec.Host)
		if err != nil || len(names) == 0 {
			out.Status = "MISSING"
			out.Hint = fmt.Sprintf("Configure Reverse DNS (PTR) at your VPS provider for %s -> %s", rec.Host, rec.Value)
			return out
		}
		out.Actual = names
		expectedHost := strings.TrimSuffix(strings.ToLower(rec.Value), ".")
		for _, n := range names {
			if strings.TrimSuffix(strings.ToLower(n), ".") == expectedHost {
				out.Status = "PASS"
				return out
			}
		}
		out.Status = "MISMATCH"
		out.Hint = fmt.Sprintf("PTR record should resolve to %s", rec.Value)

	case "TXT":
		txts, err := resolver.LookupTXT(ctx, rec.Host)
		if err != nil || len(txts) == 0 {
			out.Status = "MISSING"
			out.Hint = fmt.Sprintf("Add TXT record at %s", rec.Host)
			return out
		}
		out.Actual = txts
		switch rec.Purpose {
		case "SPF":
			for _, t := range txts {
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
					out.Status = "PASS"
					return out
				}
			}
			out.Status = "MISSING"
			out.Hint = "No TXT record starting with v=spf1 found"
		case "DKIM":
			if strings.HasPrefix(rec.Value, "(") {
				out.Status = "WARN"
				out.Hint = "Generate a DKIM key first before verifying"
				return out
			}
			normExp := normalizeTXT(rec.Value)
			for _, t := range txts {
				if normalizeTXT(t) == normExp || (strings.Contains(t, "v=DKIM1") && strings.Contains(normalizeTXT(t), extractDKIMKey(normExp))) {
					out.Status = "PASS"
					return out
				}
			}
			out.Status = "MISMATCH"
			out.Hint = fmt.Sprintf("Update DKIM TXT record at %s to match the generated public key", rec.Host)
		case "DMARC":
			for _, t := range txts {
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=dmarc1") {
					out.Status = "PASS"
					return out
				}
			}
			out.Status = "MISSING"
			out.Hint = "No TXT record starting with v=DMARC1 found"
		case "MTA-STS Policy ID":
			for _, t := range txts {
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=stsv1") {
					out.Status = "PASS"
					return out
				}
			}
			out.Status = "MISSING"
		case "TLS-RPT":
			for _, t := range txts {
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=tlsrptv1") {
					out.Status = "PASS"
					return out
				}
			}
			out.Status = "MISSING"
		}
	}

	return out
}

func normalizeTXT(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\"", "")), "")
}

func extractDKIMKey(norm string) string {
	if _, after, ok := strings.Cut(norm, "p="); ok {
		if key, _, found := strings.Cut(after, ";"); found {
			return "p=" + key
		}
		return "p=" + after
	}
	return norm
}
