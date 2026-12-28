package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"mail-control-api/internal/auth"
	"mail-control-api/internal/dms"
	"mail-control-api/internal/dns"
	"mail-control-api/internal/store"
)

type domainResponse struct {
	store.DomainRecord
	MailboxCount int `json:"mailbox_count"`
	AliasCount   int `json:"alias_count"`
}

func (s *Server) countDomainResources(domain string) (mailboxes int, aliases int) {
	if s.Files == nil {
		return 0, 0
	}
	d := strings.ToLower(domain)
	if accs, err := s.Files.ListAccounts(); err == nil {
		for _, a := range accs {
			if a.Domain == d {
				mailboxes++
			}
		}
	}
	if als, err := s.Files.ListAliases(); err == nil {
		for _, a := range als {
			if strings.HasSuffix(a.Source, "@"+d) {
				aliases++
			}
		}
	}
	return mailboxes, aliases
}

func (s *Server) handleListDomains(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	domains, err := s.Store.ListDomains(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	out := make([]domainResponse, 0, len(domains))
	for _, d := range domains {
		if !p.CanAccessDomain(d.Domain) {
			continue
		}
		mb, al := s.countDomainResources(d.Domain)
		out = append(out, domainResponse{
			DomainRecord: d,
			MailboxCount: mb,
			AliasCount:   al,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"domains": out})
}

func (s *Server) handleCreateDomain(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain       string `json:"domain"`
		MaxMailboxes int    `json:"max_mailboxes"`
		MaxAliases   int    `json:"max_aliases"`
		DefaultQuota string `json:"default_quota"`
		GenerateDKIM *bool  `json:"generate_dkim"`
		DKIMSelector string `json:"dkim_selector"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	req.Domain = strings.ToLower(strings.TrimSpace(req.Domain))
	if err := dms.ValidateDomain(req.Domain); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_domain", err.Error())
		return
	}
	if err := dms.ValidateQuota(req.DefaultQuota); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_quota", err.Error())
		return
	}
	if req.DKIMSelector == "" {
		req.DKIMSelector = "mail"
	}
	if err := dms.ValidateSelector(req.DKIMSelector); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_selector", err.Error())
		return
	}

	created, err := s.Store.CreateDomain(r.Context(), store.DomainRecord{
		Domain:       req.Domain,
		Active:       true,
		MaxMailboxes: req.MaxMailboxes,
		MaxAliases:   req.MaxAliases,
		DefaultQuota: req.DefaultQuota,
		DKIMSelector: req.DKIMSelector,
	})
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "domain_exists", "domain already exists")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	// Optionally generate DKIM key via DMS if requested (default true) and exec client is available
	shouldGenDKIM := req.GenerateDKIM == nil || *req.GenerateDKIM
	if shouldGenDKIM && s.Exec != nil {
		if res, err := s.Exec.Setup(r.Context(), "config", "dkim", "domain", created.Domain, "selector", created.DKIMSelector); err != nil || res.ExitCode != 0 {
			s.Logger.Warn("auto DKIM generation failed during domain create", "domain", created.Domain, "error", err)
		}
	}

	writeJSON(w, http.StatusCreated, domainResponse{DomainRecord: *created})
}

func (s *Server) handleGetDomain(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(chi.URLParam(r, "domain"))
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied for domain")
		return
	}

	d, err := s.Store.GetDomain(r.Context(), domain)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "domain not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	mb, al := s.countDomainResources(d.Domain)
	writeJSON(w, http.StatusOK, domainResponse{
		DomainRecord: *d,
		MailboxCount: mb,
		AliasCount:   al,
	})
}

func (s *Server) handleUpdateDomain(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(chi.URLParam(r, "domain"))
	existing, err := s.Store.GetDomain(r.Context(), domain)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "domain not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	var req struct {
		MaxMailboxes *int    `json:"max_mailboxes"`
		MaxAliases   *int    `json:"max_aliases"`
		DefaultQuota *string `json:"default_quota"`
		Active       *bool   `json:"active"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	if req.MaxMailboxes != nil {
		existing.MaxMailboxes = *req.MaxMailboxes
	}
	if req.MaxAliases != nil {
		existing.MaxAliases = *req.MaxAliases
	}
	if req.DefaultQuota != nil {
		if err := dms.ValidateQuota(*req.DefaultQuota); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_quota", err.Error())
			return
		}
		existing.DefaultQuota = *req.DefaultQuota
	}
	if req.Active != nil {
		existing.Active = *req.Active
	}

	updated, err := s.Store.UpdateDomain(r.Context(), *existing)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	mb, al := s.countDomainResources(updated.Domain)
	writeJSON(w, http.StatusOK, domainResponse{
		DomainRecord: *updated,
		MailboxCount: mb,
		AliasCount:   al,
	})
}

func (s *Server) handleDeleteDomain(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(chi.URLParam(r, "domain"))
	force := r.URL.Query().Get("force") == "true"

	if !force {
		mb, al := s.countDomainResources(domain)
		if mb > 0 || al > 0 {
			writeError(w, http.StatusConflict, "domain_in_use",
				fmt.Sprintf("domain has %d mailbox(es) and %d alias(es); pass ?force=true to delete", mb, al))
			return
		}
	}

	err := s.Store.DeleteDomain(r.Context(), domain)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "domain not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGetDomainDNS(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(chi.URLParam(r, "domain"))
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied for domain")
		return
	}
	d, err := s.Store.GetDomain(r.Context(), domain)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "domain not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	dkimVal, _ := dns.ReadDKIMPublicKey(s.Files, d.Domain, d.DKIMSelector)
	records := dns.GenerateRecords(d.Domain, s.Cfg.DMSFQDN, s.Cfg.ServerPublicIP, d.DKIMSelector, dkimVal)
	writeJSON(w, http.StatusOK, map[string]any{
		"domain":  d.Domain,
		"records": records,
	})
}

func (s *Server) handleVerifyDomainDNS(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(chi.URLParam(r, "domain"))
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied for domain")
		return
	}
	d, err := s.Store.GetDomain(r.Context(), domain)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "domain not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	dkimVal, _ := dns.ReadDKIMPublicKey(s.Files, d.Domain, d.DKIMSelector)
	report := dns.VerifyRecords(r.Context(), s.Resolver, d.Domain, s.Cfg.DMSFQDN, s.Cfg.ServerPublicIP, d.DKIMSelector, dkimVal)
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleGenerateDKIM(w http.ResponseWriter, r *http.Request) {
	s.generateOrRotateDKIM(w, r, false)
}

func (s *Server) handleRotateDKIM(w http.ResponseWriter, r *http.Request) {
	s.generateOrRotateDKIM(w, r, true)
}

func (s *Server) generateOrRotateDKIM(w http.ResponseWriter, r *http.Request, isRotate bool) {
	domain := strings.ToLower(chi.URLParam(r, "domain"))
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied for domain")
		return
	}
	d, err := s.Store.GetDomain(r.Context(), domain)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "domain not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	var req struct {
		KeyType  string `json:"keytype"`
		KeySize  int    `json:"keysize"`
		Selector string `json:"selector"`
		Force    bool   `json:"force"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	if req.KeyType == "" {
		req.KeyType = "rsa"
	}
	if req.KeyType != "rsa" && req.KeyType != "ed25519" {
		writeError(w, http.StatusBadRequest, "invalid_keytype", "keytype must be 'rsa' or 'ed25519'")
		return
	}
	if req.KeySize == 0 {
		req.KeySize = 2048
	}
	if req.KeyType == "rsa" && req.KeySize != 1024 && req.KeySize != 2048 && req.KeySize != 4096 {
		writeError(w, http.StatusBadRequest, "invalid_keysize", "keysize must be 1024, 2048, or 4096")
		return
	}
	if req.Selector == "" {
		if isRotate {
			writeError(w, http.StatusBadRequest, "missing_selector", "a new selector is required for rotation")
			return
		}
		req.Selector = d.DKIMSelector
		if req.Selector == "" {
			req.Selector = "mail"
		}
	}
	if err := dms.ValidateSelector(req.Selector); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_selector", err.Error())
		return
	}
	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}

	args := []string{"config", "dkim", "keytype", req.KeyType, "domain", d.Domain, "selector", req.Selector}
	if req.KeyType == "rsa" {
		args = append(args, "keysize", strconv.Itoa(req.KeySize))
	}
	if req.Force {
		args = append(args, "--force")
	}

	res, err := s.Exec.Setup(r.Context(), args...)
	if err != nil {
		writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
		return
	}
	if res.ExitCode != 0 {
		writeError(w, http.StatusBadGateway, "dkim_generation_failed", strings.TrimSpace(res.Stdout+" "+res.Stderr))
		return
	}

	d.DKIMSelector = req.Selector
	_, _ = s.Store.UpdateDomain(r.Context(), *d)

	dkimVal, _ := dns.ReadDKIMPublicKey(s.Files, d.Domain, req.Selector)
	writeJSON(w, http.StatusCreated, dns.Record{
		Purpose:  "DKIM",
		Type:     "TXT",
		Host:     fmt.Sprintf("%s._domainkey.%s", req.Selector, d.Domain),
		Value:    dkimVal,
		TTL:      3600,
		Required: true,
	})
}
