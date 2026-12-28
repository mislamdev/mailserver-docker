package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/go-chi/chi/v5"

	"mail-control-api/internal/auth"
	"mail-control-api/internal/dms"
	"mail-control-api/internal/sieve"
)

// validateSieveWithDMS writes the candidate script to a temporary file inside
// /tmp/docker-mailserver/ and runs `sievec` inside the DMS container before replacing
// the active script. If s.Exec is nil (unit tests without Docker), returns nil.
func (s *Server) validateSieveWithDMS(ctx context.Context, script string) error {
	if s.Exec == nil {
		return nil
	}
	checkRel := ".sieve-check.tmp.sieve"
	if err := s.Files.AtomicWriteFile(checkRel, []byte(script), 0o640); err != nil {
		return fmt.Errorf("write temp sieve: %w", err)
	}
	defer func() {
		if p, err := s.Files.ResolvePath(checkRel); err == nil {
			_ = os.Remove(p)
		}
		if p, err := s.Files.ResolvePath(".sieve-check.tmp.svbin"); err == nil {
			_ = os.Remove(p)
		}
	}()

	res, err := s.Exec.Exec(ctx, []string{
		"sievec",
		"/tmp/docker-mailserver/" + checkRel,
		"/tmp/docker-mailserver/.sieve-check.tmp.svbin",
	})
	if err != nil {
		return fmt.Errorf("sievec exec failed: %w", err)
	}
	if res.ExitCode != 0 {
		msg := strings.TrimSpace(res.Stderr)
		if msg == "" {
			msg = strings.TrimSpace(res.Stdout)
		}
		return fmt.Errorf("sieve syntax error: %s", msg)
	}
	return nil
}

func (s *Server) handleGetAutoResponder(w http.ResponseWriter, r *http.Request) {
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

	fullPath, err := s.Files.ResolvePath(email + ".dovecot.sieve")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_path", err.Error())
		return
	}
	raw, err := os.ReadFile(fullPath)
	if errors.Is(err, os.ErrNotExist) {
		writeJSON(w, http.StatusOK, sieve.AutoResponderConfig{Enabled: false})
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sieve.ParseAutoResponderScript(string(raw)))
}

func (s *Server) handleUpdateAutoResponder(w http.ResponseWriter, r *http.Request) {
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

	var req sieve.AutoResponderConfig
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	if req.ForwardTo != "" {
		if err := dms.ValidateEmail(req.ForwardTo); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_forward_to", err.Error())
			return
		}
	}

	relName := email + ".dovecot.sieve"
	if !req.Enabled {
		err := s.Files.WithLock(r.Context(), func() error {
			fullPath, err := s.Files.ResolvePath(relName)
			if err != nil {
				return err
			}
			if err := os.Remove(fullPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return nil
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, sieve.AutoResponderConfig{Enabled: false})
		return
	}

	script, err := sieve.BuildAutoResponderScript(email, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_autoresponder", err.Error())
		return
	}
	if err := s.validateSieveWithDMS(r.Context(), script); err != nil {
		writeError(w, http.StatusBadRequest, "sieve_compile_error", err.Error())
		return
	}

	err = s.Files.WithLock(r.Context(), func() error {
		return s.Files.AtomicWriteFile(relName, []byte(script), 0o640)
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, req)
}

func (s *Server) handleGetMailboxSieve(w http.ResponseWriter, r *http.Request) {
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

	fullPath, err := s.Files.ResolvePath(email + ".dovecot.sieve")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_path", err.Error())
		return
	}
	raw, err := os.ReadFile(fullPath)
	if errors.Is(err, os.ErrNotExist) {
		writeJSON(w, http.StatusOK, map[string]string{"email": email, "script": ""})
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"email": email, "script": string(raw)})
}

func (s *Server) handleUpdateMailboxSieve(w http.ResponseWriter, r *http.Request) {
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
		Script string `json:"script"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}

	relName := email + ".dovecot.sieve"
	if strings.TrimSpace(req.Script) == "" {
		err := s.Files.WithLock(r.Context(), func() error {
			fullPath, err := s.Files.ResolvePath(relName)
			if err != nil {
				return err
			}
			if err := os.Remove(fullPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return nil
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"email": email, "status": "removed"})
		return
	}

	if err := s.validateSieveWithDMS(r.Context(), req.Script); err != nil {
		writeError(w, http.StatusBadRequest, "sieve_compile_error", err.Error())
		return
	}
	err := s.Files.WithLock(r.Context(), func() error {
		return s.Files.AtomicWriteFile(relName, []byte(req.Script), 0o640)
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"email": email, "status": "updated"})
}

func (s *Server) handleGetGlobalSieve(w http.ResponseWriter, r *http.Request) {
	pos := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "position")))
	if pos != "before" && pos != "after" {
		writeError(w, http.StatusBadRequest, "invalid_position", "position must be 'before' or 'after'")
		return
	}
	fullPath, err := s.Files.ResolvePath(pos + ".dovecot.sieve")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_path", err.Error())
		return
	}
	raw, err := os.ReadFile(fullPath)
	if errors.Is(err, os.ErrNotExist) {
		writeJSON(w, http.StatusOK, map[string]string{"position": pos, "script": ""})
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"position": pos, "script": string(raw)})
}

func (s *Server) handleUpdateGlobalSieve(w http.ResponseWriter, r *http.Request) {
	pos := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "position")))
	if pos != "before" && pos != "after" {
		writeError(w, http.StatusBadRequest, "invalid_position", "position must be 'before' or 'after'")
		return
	}
	var req struct {
		Script string `json:"script"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}

	relName := pos + ".dovecot.sieve"
	if strings.TrimSpace(req.Script) == "" {
		err := s.Files.WithLock(r.Context(), func() error {
			fullPath, err := s.Files.ResolvePath(relName)
			if err != nil {
				return err
			}
			if err := os.Remove(fullPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return nil
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"position": pos, "status": "removed"})
		return
	}

	if err := s.validateSieveWithDMS(r.Context(), req.Script); err != nil {
		writeError(w, http.StatusBadRequest, "sieve_compile_error", err.Error())
		return
	}
	err := s.Files.WithLock(r.Context(), func() error {
		return s.Files.AtomicWriteFile(relName, []byte(req.Script), 0o640)
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "dms_file_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"position": pos, "status": "updated"})
}
