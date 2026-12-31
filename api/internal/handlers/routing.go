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
	"mail-control-api/internal/store"
)

func (s *Server) handleListAliases(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	filterDomain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))

	aliases, err := s.Files.ListAliases()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
		return
	}

	out := make([]dms.AliasEntry, 0, len(aliases))
	for _, a := range aliases {
		_, dom, _ := strings.Cut(a.Source, "@")
		if filterDomain != "" && dom != filterDomain {
			continue
		}
		if !p.CanAccessDomain(dom) {
			continue
		}
		out = append(out, a)
	}
	writeJSON(w, http.StatusOK, map[string]any{"aliases": out})
}

func (s *Server) handleCreateAlias(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Source       string   `json:"source"`
		Destinations []string `json:"destinations"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	req.Source = strings.ToLower(strings.TrimSpace(req.Source))
	if err := dms.ValidateEmail(req.Source); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_source", err.Error())
		return
	}
	if len(req.Destinations) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_destinations", "at least one destination email is required")
		return
	}

	cleanDests := make([]string, 0, len(req.Destinations))
	for _, d := range req.Destinations {
		d = strings.ToLower(strings.TrimSpace(d))
		if err := dms.ValidateEmail(d); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_destination", fmt.Sprintf("invalid destination %q: %v", d, err))
			return
		}
		cleanDests = append(cleanDests, d)
	}

	_, domain, _ := strings.Cut(req.Source, "@")
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied for domain")
		return
	}
	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}

	for _, dest := range cleanDests {
		res, err := s.Exec.Setup(r.Context(), "alias", "add", req.Source, dest)
		if err != nil {
			writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
			return
		}
		if res.ExitCode != 0 {
			writeError(w, http.StatusBadGateway, "alias_create_failed", strings.TrimSpace(res.Stdout+" "+res.Stderr))
			return
		}
	}

	writeJSON(w, http.StatusCreated, dms.AliasEntry{
		Source:       req.Source,
		Destinations: cleanDests,
		IsCatchAll:   false,
	})
}

func (s *Server) handleDeleteAlias(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Source      string `json:"source"`
		Destination string `json:"destination"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	req.Source = strings.ToLower(strings.TrimSpace(req.Source))
	req.Destination = strings.ToLower(strings.TrimSpace(req.Destination))
	if err := dms.ValidateEmail(req.Source); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_source", err.Error())
		return
	}
	if err := dms.ValidateEmail(req.Destination); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_destination", err.Error())
		return
	}

	_, domain, _ := strings.Cut(req.Source, "@")
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied for domain")
		return
	}
	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}

	res, err := s.Exec.Setup(r.Context(), "alias", "del", req.Source, req.Destination)
	if err != nil {
		writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
		return
	}
	if res.ExitCode != 0 {
		writeError(w, http.StatusBadGateway, "alias_delete_failed", strings.TrimSpace(res.Stdout+" "+res.Stderr))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSetCatchAll(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "domain")))
	if err := dms.ValidateDomain(domain); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_domain", err.Error())
		return
	}
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied for domain")
		return
	}

	var req struct {
		Destination string `json:"destination"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	req.Destination = strings.ToLower(strings.TrimSpace(req.Destination))
	if err := dms.ValidateEmail(req.Destination); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_destination", err.Error())
		return
	}

	key := "@" + domain
	err := s.Files.WithLock(r.Context(), func() error {
		lines, err := s.Files.ReadLines("postfix-virtual.cf")
		if err != nil {
			return err
		}
		var out []string
		for _, l := range lines {
			fields := strings.Fields(l)
			if len(fields) > 0 && strings.EqualFold(fields[0], key) {
				continue
			}
			out = append(out, l)
		}
		out = append(out, fmt.Sprintf("%s %s", key, req.Destination))
		return s.Files.AtomicWriteFile("postfix-virtual.cf", []byte(strings.Join(out, "\n")+"\n"), 0o640)
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"domain": domain, "catchall": req.Destination})
}

func (s *Server) handleDeleteCatchAll(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "domain")))
	if err := dms.ValidateDomain(domain); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_domain", err.Error())
		return
	}
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied for domain")
		return
	}

	key := "@" + domain
	err := s.Files.WithLock(r.Context(), func() error {
		lines, err := s.Files.ReadLines("postfix-virtual.cf")
		if err != nil {
			return err
		}
		var out []string
		for _, l := range lines {
			fields := strings.Fields(l)
			if len(fields) > 0 && strings.EqualFold(fields[0], key) {
				continue
			}
			out = append(out, l)
		}
		content := ""
		if len(out) > 0 {
			content = strings.Join(out, "\n") + "\n"
		}
		return s.Files.AtomicWriteFile("postfix-virtual.cf", []byte(content), 0o640)
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListSenders(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	senders, err := s.Files.ListSenders()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
		return
	}
	out := make([]dms.SenderMapping, 0, len(senders))
	for _, sm := range senders {
		_, dom, _ := strings.Cut(sm.Sender, "@")
		if p.CanAccessDomain(dom) {
			out = append(out, sm)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"senders": out})
}

func (s *Server) handleAddSender(w http.ResponseWriter, r *http.Request) {
	var req dms.SenderMapping
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	req.Sender = strings.ToLower(strings.TrimSpace(req.Sender))
	req.Login = strings.ToLower(strings.TrimSpace(req.Login))
	if err := dms.ValidateEmail(req.Sender); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_sender", err.Error())
		return
	}
	if err := dms.ValidateEmail(req.Login); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_login", err.Error())
		return
	}
	_, domain, _ := strings.Cut(req.Sender, "@")
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied for domain")
		return
	}

	err := s.Files.WithLock(r.Context(), func() error {
		lines, err := s.Files.ReadLines("postfix-senders.cf")
		if err != nil {
			return err
		}
		entry := fmt.Sprintf("%s %s", req.Sender, req.Login)
		for _, l := range lines {
			if strings.EqualFold(strings.TrimSpace(l), entry) {
				return nil
			}
		}
		lines = append(lines, entry)
		return s.Files.AtomicWriteFile("postfix-senders.cf", []byte(strings.Join(lines, "\n")+"\n"), 0o640)
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, req)
}

func (s *Server) handleDeleteSender(w http.ResponseWriter, r *http.Request) {
	var req dms.SenderMapping
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	req.Sender = strings.ToLower(strings.TrimSpace(req.Sender))
	req.Login = strings.ToLower(strings.TrimSpace(req.Login))
	_, domain, _ := strings.Cut(req.Sender, "@")
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied for domain")
		return
	}

	err := s.Files.WithLock(r.Context(), func() error {
		lines, err := s.Files.ReadLines("postfix-senders.cf")
		if err != nil {
			return err
		}
		target := fmt.Sprintf("%s %s", req.Sender, req.Login)
		var out []string
		for _, l := range lines {
			if strings.EqualFold(strings.TrimSpace(l), target) {
				continue
			}
			out = append(out, l)
		}
		content := ""
		if len(out) > 0 {
			content = strings.Join(out, "\n") + "\n"
		}
		return s.Files.AtomicWriteFile("postfix-senders.cf", []byte(content), 0o640)
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListRegexpAliases(w http.ResponseWriter, r *http.Request) {
	rules, err := s.Files.ListRegexpAliases()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) handleAddRegexpAlias(w http.ResponseWriter, r *http.Request) {
	var req dms.RegexpAlias
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	req.Pattern = strings.TrimSpace(req.Pattern)
	req.Destination = strings.ToLower(strings.TrimSpace(req.Destination))
	if !strings.HasPrefix(req.Pattern, "/") || !strings.HasSuffix(req.Pattern, "/") || strings.ContainsAny(req.Pattern, " \t\r\n") {
		writeError(w, http.StatusBadRequest, "invalid_pattern", "pattern must be a PCRE expression wrapped in /.../ without whitespace")
		return
	}
	if err := dms.ValidateEmail(req.Destination); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_destination", err.Error())
		return
	}

	err := s.Files.WithLock(r.Context(), func() error {
		lines, err := s.Files.ReadLines("postfix-regexp.cf")
		if err != nil {
			return err
		}
		lines = append(lines, fmt.Sprintf("%s %s", req.Pattern, req.Destination))
		return s.Files.AtomicWriteFile("postfix-regexp.cf", []byte(strings.Join(lines, "\n")+"\n"), 0o640)
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, req)
}

func (s *Server) handleListRelays(w http.ResponseWriter, r *http.Request) {
	relays, err := s.Files.ListRelays()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"relays": relays})
}

func (s *Server) handleAddRelay(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain   string `json:"domain"`
		Host     string `json:"host"`
		Port     int    `json:"port"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	req.Domain = strings.ToLower(strings.TrimSpace(req.Domain))
	req.Host = strings.ToLower(strings.TrimSpace(req.Host))
	if err := dms.ValidateDomain(req.Domain); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_domain", err.Error())
		return
	}
	if err := dms.ValidateDomain(req.Host); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_host", err.Error())
		return
	}
	if req.Port <= 0 {
		req.Port = 587
	}
	if req.Port > 65535 {
		writeError(w, http.StatusBadRequest, "invalid_port", "port must be 1-65535")
		return
	}
	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}

	res, err := s.Exec.Setup(r.Context(), "relay", "add-domain", req.Domain, req.Host, strconv.Itoa(req.Port))
	if err != nil {
		writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
		return
	}
	if res.ExitCode != 0 {
		writeError(w, http.StatusBadGateway, "relay_add_failed", strings.TrimSpace(res.Stdout+" "+res.Stderr))
		return
	}

	if req.Username != "" && req.Password != "" {
		authRes, err := s.Exec.Setup(r.Context(), "relay", "add-auth", req.Domain, req.Username, req.Password)
		if err != nil || authRes.ExitCode != 0 {
			writeError(w, http.StatusBadGateway, "relay_auth_failed", "relay domain added, but setting SASL credentials failed")
			return
		}
	}

	writeJSON(w, http.StatusCreated, dms.RelayEntry{
		Domain: req.Domain,
		Target: fmt.Sprintf("[%s]:%d", req.Host, req.Port),
	})
}

func (s *Server) handleDeleteRelay(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "domain")))
	if err := dms.ValidateDomain(domain); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_domain", err.Error())
		return
	}
	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}

	res, err := s.Exec.Setup(r.Context(), "relay", "del", domain)
	if err != nil {
		writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
		return
	}
	if res.ExitCode != 0 {
		writeError(w, http.StatusBadGateway, "relay_delete_failed", strings.TrimSpace(res.Stdout+" "+res.Stderr))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Saved / Reusable Forwarding Destination Addresses
// -----------------------------------------------------------------------------

func (s *Server) handleListDestinations(w http.ResponseWriter, r *http.Request) {
	items, err := s.Store.ListSavedDestinations(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"destinations": items})
}

func (s *Server) handleCreateDestination(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
		Label string `json:"label"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	if err := dms.ValidateEmail(req.Email); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_email", err.Error())
		return
	}
	created, err := s.Store.CreateSavedDestination(r.Context(), req.Email, req.Label)
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "destination_exists", "destination email is already saved")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleDeleteDestination(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid destination id")
		return
	}
	if err := s.Store.DeleteSavedDestination(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "destination not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
