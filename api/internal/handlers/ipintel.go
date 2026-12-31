package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"time"
)

type ipInspectResponse struct {
	IP           string   `json:"ip"`
	IsPrivate    bool     `json:"is_private"`
	PTR          []string `json:"ptr"`
	ForwardIPs   []string `json:"forward_ips,omitempty"`
	Organization string   `json:"organization,omitempty"`
	NetworkName  string   `json:"network_name,omitempty"`
	Range        string   `json:"range,omitempty"`
	Country      string   `json:"country,omitempty"`
	AbuseEmail   string   `json:"abuse_email,omitempty"`
	Status       []string `json:"status,omitempty"`
	RDAPError    string   `json:"rdap_error,omitempty"`
	TraceRoute   string   `json:"trace_route,omitempty"`
	TraceError   string   `json:"trace_error,omitempty"`
}

func (s *Server) handleInspectIP(w http.ResponseWriter, r *http.Request) {
	rawIP := urlParam(r, "ip")
	parsed := net.ParseIP(rawIP)
	if parsed == nil {
		writeError(w, http.StatusBadRequest, "invalid_ip", "a valid single IPv4 or IPv6 address is required")
		return
	}
	ipStr := parsed.String()
	wantTrace := r.URL.Query().Get("trace") == "true"

	resp := ipInspectResponse{
		IP:        ipStr,
		IsPrivate: parsed.IsPrivate() || parsed.IsLoopback() || parsed.IsLinkLocalUnicast(),
		PTR:       []string{},
	}

	// 1. Reverse DNS (PTR) + Forward verification
	dnsCtx, cancelDNS := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancelDNS()
	if s.Resolver != nil {
		if ptrs, err := s.Resolver.LookupAddr(dnsCtx, ipStr); err == nil && len(ptrs) > 0 {
			resp.PTR = ptrs
			primary := strings.TrimSuffix(ptrs[0], ".")
			if addrs, err := s.Resolver.LookupHost(dnsCtx, primary); err == nil {
				resp.ForwardIPs = addrs
			}
		}
	}

	// 2. RDAP (Official IANA/RIR JSON WHOIS: organization, country, CIDR range, abuse email)
	if !resp.IsPrivate {
		rdapCtx, cancelRDAP := context.WithTimeout(r.Context(), 6*time.Second)
		defer cancelRDAP()
		if err := populateRDAP(rdapCtx, ipStr, &resp); err != nil {
			resp.RDAPError = err.Error()
		}
	} else {
		resp.Organization = "Private / Local Network"
	}

	// 3. Optional on-demand route trace (bounded to 15 hops, 1s wait per hop)
	if wantTrace {
		traceCtx, cancelTrace := context.WithTimeout(r.Context(), 14*time.Second)
		defer cancelTrace()
		out, err := runRouteTrace(traceCtx, ipStr)
		if err != nil {
			resp.TraceError = err.Error()
		}
		resp.TraceRoute = out
	}

	writeJSON(w, http.StatusOK, resp)
}

func populateRDAP(ctx context.Context, ip string, out *ipInspectResponse) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://rdap.org/ip/"+ip, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "mail-control-api/1.0")

	client := &http.Client{Timeout: 6 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("RDAP lookup returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return err
	}

	var doc struct {
		Name         string   `json:"name"`
		Country      string   `json:"country"`
		StartAddress string   `json:"startAddress"`
		EndAddress   string   `json:"endAddress"`
		Status       []string `json:"status"`
		Cidr0        []struct {
			V4Prefix string `json:"v4prefix"`
			V6Prefix string `json:"v6prefix"`
			Length   int    `json:"length"`
		} `json:"cidr0_cidrs"`
		Entities []rdapEntity `json:"entities"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return err
	}

	out.NetworkName = doc.Name
	out.Country = doc.Country
	out.Status = doc.Status
	if len(doc.Cidr0) > 0 {
		prefix := doc.Cidr0[0].V4Prefix
		if prefix == "" {
			prefix = doc.Cidr0[0].V6Prefix
		}
		if prefix != "" {
			out.Range = fmt.Sprintf("%s/%d", prefix, doc.Cidr0[0].Length)
		}
	}
	if out.Range == "" && doc.StartAddress != "" && doc.EndAddress != "" {
		out.Range = doc.StartAddress + " - " + doc.EndAddress
	}

	extractRDAPEntities(doc.Entities, out)
	return nil
}

type rdapEntity struct {
	Roles      []string     `json:"roles"`
	VCardArray []any        `json:"vcardArray"`
	Entities   []rdapEntity `json:"entities"`
}

func extractRDAPEntities(entities []rdapEntity, out *ipInspectResponse) {
	for _, ent := range entities {
		fn, email := parseVCard(ent.VCardArray)
		isAbuse := false
		isRegistrant := false
		for _, role := range ent.Roles {
			r := strings.ToLower(role)
			if r == "abuse" {
				isAbuse = true
			}
			if r == "registrant" || r == "administrative" || r == "technical" {
				isRegistrant = true
			}
		}
		if isAbuse && email != "" && out.AbuseEmail == "" {
			out.AbuseEmail = email
		}
		if fn != "" && (out.Organization == "" || isRegistrant) && !isAbuse {
			out.Organization = fn
		}
		if len(ent.Entities) > 0 {
			extractRDAPEntities(ent.Entities, out)
		}
	}
}

func parseVCard(vcard []any) (fn string, email string) {
	if len(vcard) < 2 {
		return "", ""
	}
	props, ok := vcard[1].([]any)
	if !ok {
		return "", ""
	}
	for _, item := range props {
		arr, ok := item.([]any)
		if !ok || len(arr) < 4 {
			continue
		}
		key, _ := arr[0].(string)
		val, _ := arr[3].(string)
		switch strings.ToLower(key) {
		case "fn":
			if fn == "" {
				fn = strings.TrimSpace(val)
			}
		case "email":
			if email == "" {
				email = strings.TrimSpace(val)
			}
		}
	}
	return fn, email
}

func runRouteTrace(ctx context.Context, ip string) (string, error) {
	// Prefer traceroute (available in Alpine BusyBox & macOS/Linux), fallback to tracepath
	if path, err := exec.LookPath("traceroute"); err == nil {
		cmd := exec.CommandContext(ctx, path, "-n", "-m", "15", "-w", "1", "-q", "1", ip)
		out, err := cmd.CombinedOutput()
		text := strings.TrimSpace(string(out))
		if err != nil && text == "" {
			return "", err
		}
		return text, nil
	}
	if path, err := exec.LookPath("tracepath"); err == nil {
		cmd := exec.CommandContext(ctx, path, "-n", "-m", "15", ip)
		out, err := cmd.CombinedOutput()
		text := strings.TrimSpace(string(out))
		if err != nil && text == "" {
			return "", err
		}
		return text, nil
	}
	return "", fmt.Errorf("traceroute/tracepath binary not available in container")
}
