package handlers

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"

	"mail-control-api/internal/auth"
	"mail-control-api/internal/dms"
)

var allowedShareRights = []string{
	"lookup", "read", "write-seen", "write", "insert", "post", "expunge", "create", "delete", "admin",
}

func (s *Server) handleListShares(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	shares, err := s.Files.ListShares()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
		return
	}
	out := make([]dms.ShareEntry, 0, len(shares))
	for _, sh := range shares {
		_, dom, _ := strings.Cut(sh.Owner, "@")
		if p.CanAccessDomain(dom) {
			out = append(out, sh)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"shares": out})
}

func (s *Server) handleAddShare(w http.ResponseWriter, r *http.Request) {
	var req dms.ShareEntry
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	req.Owner = strings.ToLower(strings.TrimSpace(req.Owner))
	req.User = strings.ToLower(strings.TrimSpace(req.User))
	req.Mailbox = strings.TrimSpace(req.Mailbox)

	if err := dms.ValidateEmail(req.Owner); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_owner", err.Error())
		return
	}
	if err := dms.ValidateEmail(req.User); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_user", err.Error())
		return
	}
	if req.Mailbox == "" || strings.ContainsAny(req.Mailbox, "|\r\n") {
		writeError(w, http.StatusBadRequest, "invalid_mailbox", "mailbox folder name is required")
		return
	}
	for _, rt := range req.Rights {
		if !slices.Contains(allowedShareRights, rt) {
			writeError(w, http.StatusBadRequest, "invalid_right", "unsupported ACL right: "+rt)
			return
		}
	}

	_, domain, _ := strings.Cut(req.Owner, "@")
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied for domain")
		return
	}
	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}

	args := append([]string{"share", "add", req.Owner, req.Mailbox, req.User}, req.Rights...)
	res, err := s.Exec.Setup(r.Context(), args...)
	if err != nil {
		writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
		return
	}
	if res.ExitCode != 0 {
		writeError(w, http.StatusBadGateway, "share_add_failed", strings.TrimSpace(res.Stdout+" "+res.Stderr))
		return
	}
	writeJSON(w, http.StatusCreated, req)
}

func (s *Server) handleDeleteShare(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Owner   string `json:"owner"`
		Mailbox string `json:"mailbox"`
		User    string `json:"user"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	req.Owner = strings.ToLower(strings.TrimSpace(req.Owner))
	req.User = strings.ToLower(strings.TrimSpace(req.User))
	req.Mailbox = strings.TrimSpace(req.Mailbox)

	if err := dms.ValidateEmail(req.Owner); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_owner", err.Error())
		return
	}
	if err := dms.ValidateEmail(req.User); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_user", err.Error())
		return
	}
	_, domain, _ := strings.Cut(req.Owner, "@")
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied for domain")
		return
	}
	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}

	res, err := s.Exec.Setup(r.Context(), "share", "del", req.Owner, req.Mailbox, req.User)
	if err != nil {
		writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
		return
	}
	if res.ExitCode != 0 {
		writeError(w, http.StatusBadGateway, "share_del_failed", strings.TrimSpace(res.Stdout+" "+res.Stderr))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListMasters(w http.ResponseWriter, r *http.Request) {
	masters, err := s.Files.ListMasters()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"masters": masters})
}

func (s *Server) handleAddMaster(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || strings.ContainsAny(req.Username, " \t\r\n|*") {
		writeError(w, http.StatusBadRequest, "invalid_username", "invalid master username")
		return
	}
	if len(req.Password) < 10 || strings.ContainsAny(req.Password, "\r\n") {
		writeError(w, http.StatusBadRequest, "invalid_password", "master password must be at least 10 characters")
		return
	}
	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}

	res, err := s.Exec.Setup(r.Context(), "dovecot-master", "add", req.Username, req.Password)
	if err != nil {
		writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
		return
	}
	if res.ExitCode != 0 {
		writeError(w, http.StatusBadGateway, "master_add_failed", strings.TrimSpace(res.Stdout+" "+res.Stderr))
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"username": req.Username})
}

func (s *Server) handleDeleteMaster(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(chi.URLParam(r, "username"))
	if username == "" || strings.ContainsAny(username, " \t\r\n|*") {
		writeError(w, http.StatusBadRequest, "invalid_username", "invalid master username")
		return
	}
	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}

	res, err := s.Exec.Setup(r.Context(), "dovecot-master", "del", username)
	if err != nil {
		writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
		return
	}
	if res.ExitCode != 0 {
		writeError(w, http.StatusBadGateway, "master_del_failed", strings.TrimSpace(res.Stdout+" "+res.Stderr))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
