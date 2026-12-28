package handlers

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"mail-control-api/internal/auth"
	"mail-control-api/internal/dms"
)

// -----------------------------------------------------------------------------
// System Status & Traffic Summary (pflogsumm)
// -----------------------------------------------------------------------------

func (s *Server) handleSystemStatus(w http.ResponseWriter, r *http.Request) {
	dmsHealthy := false
	if s.Exec != nil {
		if ok, err := s.Exec.Healthcheck(r.Context()); err == nil {
			dmsHealthy = ok
		}
	}

	domains, _ := s.Store.ListDomains(r.Context())
	accounts, _ := s.Files.ListAccounts()
	aliases, _ := s.Files.ListAliases()

	writeJSON(w, http.StatusOK, map[string]any{
		"fqdn":            s.Cfg.DMSFQDN,
		"dms_healthy":     dmsHealthy,
		"domains_count":   len(domains),
		"mailboxes_count": len(accounts),
		"aliases_count":   len(aliases),
		"webmail_url":     s.Cfg.WebmailURL,
		"timestamp":       time.Now().UTC().Format(time.RFC3339),
	})
}

var pflogsummLineRe = regexp.MustCompile(`^\s*(\d+)\s+(received|delivered|forwarded|deferred|bounced|rejected)\b`)

func (s *Server) handleSystemSummary(w http.ResponseWriter, r *http.Request) {
	rng := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("range")))
	if rng != "yesterday" {
		rng = "today"
	}
	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}

	res, err := s.Exec.Exec(r.Context(), []string{"pflogsumm", "-d", rng, "/var/log/mail/mail.log"})
	if err != nil {
		writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
		return
	}

	stats := map[string]any{
		"range":     rng,
		"received":  0,
		"delivered": 0,
		"forwarded": 0,
		"deferred":  0,
		"bounced":   0,
		"rejected":  0,
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		if m := pflogsummLineRe.FindStringSubmatch(strings.ToLower(line)); len(m) == 3 {
			if n, err := strconv.Atoi(m[1]); err == nil {
				stats[m[2]] = n
			}
		}
	}
	writeJSON(w, http.StatusOK, stats)
}

// -----------------------------------------------------------------------------
// Live Mail Log Streaming (SSE for Web Terminal)
// -----------------------------------------------------------------------------

func (s *Server) handleStreamLogs(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming_unsupported", "streaming not supported")
		return
	}

	serviceFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("service")))
	queryFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("query")))
	linesParam := 100
	if raw := r.URL.Query().Get("lines"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 && n <= 1000 {
			linesParam = n
		}
	}

	logPath := filepath.Join(s.Cfg.DMSLogsDir, "mail.log")
	f, err := os.Open(logPath)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "log_unavailable", "mail.log not readable: "+err.Error())
		return
	}
	defer f.Close()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // Disables buffering in 1Panel OpenResty/Nginx
	w.WriteHeader(http.StatusOK)

	matches := func(line string) bool {
		low := strings.ToLower(line)
		if serviceFilter != "" && !strings.Contains(low, serviceFilter) {
			return false
		}
		if queryFilter != "" && !strings.Contains(low, queryFilter) {
			return false
		}
		return true
	}

	sendEvent := func(line string) {
		payload, _ := json.Marshal(map[string]string{"line": line})
		_, _ = fmt.Fprintf(w, "data: %s\n\n", payload)
	}

	// Replay last N matching lines
	if linesParam > 0 {
		var ring []string
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			l := sc.Text()
			if matches(l) {
				ring = append(ring, l)
				if len(ring) > linesParam {
					ring = ring[1:]
				}
			}
		}
		for _, l := range ring {
			sendEvent(l)
		}
		flusher.Flush()
	} else {
		_, _ = f.Seek(0, io.SeekEnd)
	}

	// In single-shot test mode (?follow=false), exit cleanly after replay
	if r.URL.Query().Get("follow") == "false" {
		return
	}

	reader := bufio.NewReader(f)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					break
				}
				line = strings.TrimRight(line, "\r\n")
				if line != "" && matches(line) {
					sendEvent(line)
					flusher.Flush()
				}
			}
		}
	}
}

// -----------------------------------------------------------------------------
// Postfix Mail Queue Management
// -----------------------------------------------------------------------------

func (s *Server) handleListQueue(w http.ResponseWriter, r *http.Request) {
	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}
	res, err := s.Exec.Postqueue(r.Context(), "-j")
	if err != nil {
		writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
		return
	}
	if res.ExitCode != 0 {
		writeError(w, http.StatusBadGateway, "queue_list_failed", strings.TrimSpace(res.Stdout+" "+res.Stderr))
		return
	}

	items := make([]json.RawMessage, 0)
	for _, line := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		items = append(items, json.RawMessage(line))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"count": len(items),
		"queue": items,
	})
}

func (s *Server) handleFlushQueue(w http.ResponseWriter, r *http.Request) {
	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}
	res, err := s.Exec.Postqueue(r.Context(), "-f")
	if err != nil {
		writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
		return
	}
	if res.ExitCode != 0 {
		writeError(w, http.StatusBadGateway, "queue_flush_failed", strings.TrimSpace(res.Stdout+" "+res.Stderr))
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "flushed"})
}

func (s *Server) handleDeleteQueueItem(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if err := dms.ValidateQueueID(id); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_queue_id", err.Error())
		return
	}
	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}
	res, err := s.Exec.Postsuper(r.Context(), "-d", id)
	if err != nil {
		writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
		return
	}
	if res.ExitCode != 0 {
		writeError(w, http.StatusBadGateway, "queue_delete_failed", strings.TrimSpace(res.Stdout+" "+res.Stderr))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// Fail2ban Security Controls
// -----------------------------------------------------------------------------

func (s *Server) handleFail2banStatus(w http.ResponseWriter, r *http.Request) {
	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}
	res, err := s.Exec.Setup(r.Context(), "fail2ban", "status")
	if err != nil {
		writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"exit_code": res.ExitCode,
		"output":    strings.TrimSpace(res.Stdout),
	})
}

func (s *Server) handleFail2banAction(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			IP string `json:"ip"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
			return
		}
		req.IP = strings.TrimSpace(req.IP)
		if err := dms.ValidateIPOrCIDR(req.IP); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_ip", err.Error())
			return
		}
		if s.Exec == nil {
			writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
			return
		}
		res, err := s.Exec.Setup(r.Context(), "fail2ban", action, req.IP)
		if err != nil {
			writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
			return
		}
		if res.ExitCode != 0 {
			writeError(w, http.StatusBadGateway, "fail2ban_failed", strings.TrimSpace(res.Stdout+" "+res.Stderr))
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"action": action,
			"ip":     req.IP,
			"output": strings.TrimSpace(res.Stdout),
		})
	}
}

// -----------------------------------------------------------------------------
// Webmail (Roundcube) Launch / SSO Token
// -----------------------------------------------------------------------------

func (s *Server) handleWebmailSSOToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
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
	_, domain, _ := strings.Cut(req.Email, "@")
	p, _ := auth.FromContext(r.Context())
	if !p.CanAccessDomain(domain) && !(p.Role == auth.RoleMailboxUser && strings.EqualFold(p.Actor, req.Email)) {
		writeError(w, http.StatusForbidden, "forbidden", "access denied")
		return
	}

	expiresAt := time.Now().UTC().Add(5 * time.Minute)
	token := ""
	if s.Cfg.JWTSecret != "" {
		tok, err := auth.SignJWT(auth.Claims{
			Subject:   req.Email,
			Role:      auth.RoleMailboxUser,
			ExpiresAt: expiresAt.Unix(),
		}, s.Cfg.JWTSecret)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "token_error", err.Error())
			return
		}
		token = tok
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"email":       req.Email,
		"webmail_url": s.Cfg.WebmailURL + "/?_user=" + req.Email,
		"token":       token,
		"expires_at":  expiresAt.Format(time.RFC3339),
	})
}
