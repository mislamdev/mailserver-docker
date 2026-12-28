package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"mail-control-api/internal/auth"
	"mail-control-api/internal/dms"
	"mail-control-api/internal/store"
)

type mailboxRestrictions struct {
	SendBlocked    bool `json:"send_blocked"`
	ReceiveBlocked bool `json:"receive_blocked"`
}

type mailboxResponse struct {
	Email                string              `json:"email"`
	Domain               string              `json:"domain"`
	QuotaLimit           string              `json:"quota_limit,omitempty"`
	QuotaUsedBytes       int64               `json:"quota_used_bytes"`
	QuotaLimitBytes      int64               `json:"quota_limit_bytes,omitempty"`
	Restrictions         mailboxRestrictions `json:"restrictions"`
	AutoresponderEnabled bool                `json:"autoresponder_enabled"`
}

func (s *Server) queryLiveQuota(ctx context.Context, email string) (usedBytes int64, limitBytes int64) {
	if s.Exec == nil {
		return 0, 0
	}
	res, err := s.Exec.Doveadm(ctx, "quota", "get", "-u", email)
	if err != nil || res.ExitCode != 0 {
		return 0, 0
	}
	// Example output:
	// Quota name Type    Value Limit %
	// User quota STORAGE  1024 1048576 0
	for _, line := range strings.Split(res.Stdout, "\n") {
		fields := strings.Fields(line)
		for i, f := range fields {
			if f == "STORAGE" && i+2 < len(fields) {
				if v, err := strconv.ParseInt(fields[i+1], 10, 64); err == nil {
					usedBytes = v * 1024
				}
				if l, err := strconv.ParseInt(fields[i+2], 10, 64); err == nil {
					limitBytes = l * 1024
				}
				return usedBytes, limitBytes
			}
		}
	}
	return 0, 0
}

func (s *Server) hasAutoresponder(email string) bool {
	if s.Files == nil {
		return false
	}
	p, err := s.Files.ResolvePath(email + ".dovecot.sieve")
	if err != nil {
		return false
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	return strings.Contains(string(raw), "vacation")
}

func (s *Server) handleListMailboxes(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	filterDomain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))

	accounts, err := s.Files.ListAccounts()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
		return
	}
	quotas, _ := s.Files.ListQuotas()
	sendRestricted, _ := s.Files.ListRestrictedEmails("postfix-send-access.cf")
	recvRestricted, _ := s.Files.ListRestrictedEmails("postfix-receive-access.cf")

	out := make([]mailboxResponse, 0, len(accounts))
	for _, acc := range accounts {
		if filterDomain != "" && acc.Domain != filterDomain {
			continue
		}
		if !p.CanAccessDomain(acc.Domain) {
			continue
		}
		used, limit := s.queryLiveQuota(r.Context(), acc.Email)
		out = append(out, mailboxResponse{
			Email:           acc.Email,
			Domain:          acc.Domain,
			QuotaLimit:      quotas[acc.Email],
			QuotaUsedBytes:  used,
			QuotaLimitBytes: limit,
			Restrictions: mailboxRestrictions{
				SendBlocked:    sendRestricted[acc.Email],
				ReceiveBlocked: recvRestricted[acc.Email],
			},
			AutoresponderEnabled: s.hasAutoresponder(acc.Email),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"mailboxes": out})
}

func (s *Server) handleCreateMailbox(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		Quota    string `json:"quota"`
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
	if len(req.Password) < 8 || strings.ContainsAny(req.Password, "\r\n") {
		writeError(w, http.StatusBadRequest, "invalid_password", "password must be at least 8 characters without newlines")
		return
	}
	if err := dms.ValidateQuota(req.Quota); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_quota", err.Error())
		return
	}

	_, domain, _ := strings.Cut(req.Email, "@")
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied for domain")
		return
	}

	// Enforce domain limits if registered in SQLite
	if dom, err := s.Store.GetDomain(r.Context(), domain); err == nil {
		if !dom.Active {
			writeError(w, http.StatusForbidden, "domain_inactive", "domain is disabled")
			return
		}
		if dom.MaxMailboxes > 0 {
			mbCount, _ := s.countDomainResources(domain)
			if mbCount >= dom.MaxMailboxes {
				writeError(w, http.StatusConflict, "quota_exceeded", "domain max_mailboxes limit reached")
				return
			}
		}
		if req.Quota == "" && dom.DefaultQuota != "" {
			req.Quota = dom.DefaultQuota
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}

	res, err := s.Exec.Setup(r.Context(), "email", "add", req.Email, req.Password)
	if err != nil {
		writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
		return
	}
	if res.ExitCode != 0 {
		writeError(w, http.StatusBadGateway, "mailbox_create_failed", strings.TrimSpace(res.Stdout+" "+res.Stderr))
		return
	}

	if req.Quota != "" && req.Quota != "0" {
		if qRes, err := s.Exec.Setup(r.Context(), "quota", "set", req.Email, req.Quota); err != nil || qRes.ExitCode != 0 {
			s.Logger.Warn("failed to set initial mailbox quota", "email", req.Email, "quota", req.Quota, "error", err)
		}
	}

	writeJSON(w, http.StatusCreated, mailboxResponse{
		Email:      req.Email,
		Domain:     domain,
		QuotaLimit: req.Quota,
	})
}

func (s *Server) handleGetMailbox(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "email")))
	if err := dms.ValidateEmail(email); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_email", err.Error())
		return
	}
	_, domain, _ := strings.Cut(email, "@")
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) && !(p.Role == auth.RoleMailboxUser && strings.EqualFold(p.Actor, email)) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied")
		return
	}

	accounts, err := s.Files.ListAccounts()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
		return
	}
	found := false
	for _, a := range accounts {
		if a.Email == email {
			found = true
			break
		}
	}
	if !found {
		writeError(w, http.StatusNotFound, "not_found", "mailbox not found")
		return
	}

	quotas, _ := s.Files.ListQuotas()
	sendRestricted, _ := s.Files.ListRestrictedEmails("postfix-send-access.cf")
	recvRestricted, _ := s.Files.ListRestrictedEmails("postfix-receive-access.cf")
	used, limit := s.queryLiveQuota(r.Context(), email)

	writeJSON(w, http.StatusOK, mailboxResponse{
		Email:           email,
		Domain:          domain,
		QuotaLimit:      quotas[email],
		QuotaUsedBytes:  used,
		QuotaLimitBytes: limit,
		Restrictions: mailboxRestrictions{
			SendBlocked:    sendRestricted[email],
			ReceiveBlocked: recvRestricted[email],
		},
		AutoresponderEnabled: s.hasAutoresponder(email),
	})
}

func (s *Server) handleUpdateMailboxPassword(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "email")))
	if err := dms.ValidateEmail(email); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_email", err.Error())
		return
	}
	_, domain, _ := strings.Cut(email, "@")
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) && !(p.Role == auth.RoleMailboxUser && strings.EqualFold(p.Actor, email)) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied")
		return
	}

	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	if len(req.Password) < 8 || strings.ContainsAny(req.Password, "\r\n") {
		writeError(w, http.StatusBadRequest, "invalid_password", "password must be at least 8 characters without newlines")
		return
	}
	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}

	res, err := s.Exec.Setup(r.Context(), "email", "update", email, req.Password)
	if err != nil {
		writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
		return
	}
	if res.ExitCode != 0 {
		writeError(w, http.StatusBadGateway, "password_update_failed", strings.TrimSpace(res.Stdout+" "+res.Stderr))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated", "email": email})
}

func (s *Server) handleDeleteMailbox(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "email")))
	if err := dms.ValidateEmail(email); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_email", err.Error())
		return
	}
	_, domain, _ := strings.Cut(email, "@")
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied for domain")
		return
	}
	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}

	args := []string{"email", "del"}
	if r.URL.Query().Get("purge_data") == "true" {
		args = append(args, "-y")
	}
	args = append(args, email)

	res, err := s.Exec.Setup(r.Context(), args...)
	if err != nil {
		writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
		return
	}
	if res.ExitCode != 0 {
		writeError(w, http.StatusBadGateway, "mailbox_delete_failed", strings.TrimSpace(res.Stdout+" "+res.Stderr))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSetMailboxQuota(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "email")))
	if err := dms.ValidateEmail(email); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_email", err.Error())
		return
	}
	_, domain, _ := strings.Cut(email, "@")
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied for domain")
		return
	}

	var req struct {
		Quota string `json:"quota"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	req.Quota = strings.TrimSpace(req.Quota)
	if err := dms.ValidateQuota(req.Quota); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_quota", err.Error())
		return
	}
	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}

	var (
		res *dms.ExecResult
		err error
	)
	if req.Quota == "" || req.Quota == "0" {
		res, err = s.Exec.Setup(r.Context(), "quota", "del", email)
	} else {
		res, err = s.Exec.Setup(r.Context(), "quota", "set", email, req.Quota)
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
		return
	}
	if res.ExitCode != 0 {
		writeError(w, http.StatusBadGateway, "quota_update_failed", strings.TrimSpace(res.Stdout+" "+res.Stderr))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"email": email, "quota": req.Quota})
}

func (s *Server) handleExpungeMailbox(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "email")))
	if err := dms.ValidateEmail(email); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_email", err.Error())
		return
	}
	_, domain, _ := strings.Cut(email, "@")
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied for domain")
		return
	}

	var req struct {
		Mailbox string `json:"mailbox"`
		Days    int    `json:"days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	if req.Mailbox != "Trash" && req.Mailbox != "Junk" && req.Mailbox != "Drafts" {
		writeError(w, http.StatusBadRequest, "invalid_mailbox", "mailbox must be Trash, Junk, or Drafts")
		return
	}
	if req.Days < 1 || req.Days > 3650 {
		writeError(w, http.StatusBadRequest, "invalid_days", "days must be between 1 and 3650")
		return
	}
	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}

	res, err := s.Exec.Doveadm(r.Context(), "expunge", "-u", email, "mailbox", req.Mailbox, "savedbefore", fmt.Sprintf("%dd", req.Days))
	if err != nil {
		writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
		return
	}
	if res.ExitCode != 0 {
		writeError(w, http.StatusBadGateway, "expunge_failed", strings.TrimSpace(res.Stdout+" "+res.Stderr))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"email": email, "mailbox": req.Mailbox, "older_than_days": req.Days})
}

func (s *Server) handleGetMailboxRestrictions(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "email")))
	if err := dms.ValidateEmail(email); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_email", err.Error())
		return
	}
	_, domain, _ := strings.Cut(email, "@")
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied for domain")
		return
	}

	sendRestricted, _ := s.Files.ListRestrictedEmails("postfix-send-access.cf")
	recvRestricted, _ := s.Files.ListRestrictedEmails("postfix-receive-access.cf")
	writeJSON(w, http.StatusOK, mailboxRestrictions{
		SendBlocked:    sendRestricted[email],
		ReceiveBlocked: recvRestricted[email],
	})
}

func (s *Server) handleUpdateMailboxRestrictions(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "email")))
	if err := dms.ValidateEmail(email); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_email", err.Error())
		return
	}
	_, domain, _ := strings.Cut(email, "@")
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied for domain")
		return
	}

	var req mailboxRestrictions
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}

	sendRestricted, _ := s.Files.ListRestrictedEmails("postfix-send-access.cf")
	recvRestricted, _ := s.Files.ListRestrictedEmails("postfix-receive-access.cf")

	if req.SendBlocked != sendRestricted[email] {
		action := "del"
		if req.SendBlocked {
			action = "add"
		}
		if res, err := s.Exec.Setup(r.Context(), "email", "restrict", action, "send", email); err != nil || res.ExitCode != 0 {
			writeError(w, http.StatusBadGateway, "restrict_failed", "failed to update send restriction")
			return
		}
	}

	if req.ReceiveBlocked != recvRestricted[email] {
		action := "del"
		if req.ReceiveBlocked {
			action = "add"
		}
		if res, err := s.Exec.Setup(r.Context(), "email", "restrict", action, "receive", email); err != nil || res.ExitCode != 0 {
			writeError(w, http.StatusBadGateway, "restrict_failed", "failed to update receive restriction")
			return
		}
	}

	writeJSON(w, http.StatusOK, req)
}
