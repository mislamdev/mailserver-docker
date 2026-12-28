package handlers

import (
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/go-chi/chi/v5"

	"mail-control-api/internal/autoconfig"
	"mail-control-api/internal/dms"
)

var autodiscoverEmailRe = regexp.MustCompile(`(?i)<EMailAddress>\s*([^<\s]+)\s*</EMailAddress>`)

func (s *Server) handleMTASTS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(autoconfig.MTASTSPolicy(s.Cfg.DMSFQDN, "testing", 604800)))
}

func (s *Server) handleMozillaAutoconfig(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("emailaddress")))
	if _, after, ok := strings.Cut(domain, "@"); ok {
		domain = after
	}
	if domain == "" {
		host := strings.ToLower(strings.Split(r.Host, ":")[0])
		domain = strings.TrimPrefix(host, "autoconfig.")
	}
	if domain == "" {
		domain = s.Cfg.DMSFQDN
	}

	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(autoconfig.MozillaAutoconfigXML(domain, s.Cfg.DMSFQDN)))
}

func (s *Server) handleMicrosoftAutodiscover(w http.ResponseWriter, r *http.Request) {
	email := strings.TrimSpace(r.URL.Query().Get("email"))
	if email == "" && r.Body != nil {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 16384))
		if m := autodiscoverEmailRe.FindSubmatch(body); len(m) == 2 {
			email = string(m[1])
		}
	}
	if email == "" {
		email = "user@" + strings.TrimPrefix(strings.ToLower(strings.Split(r.Host, ":")[0]), "autodiscover.")
	}

	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(autoconfig.MicrosoftAutodiscoverXML(email, s.Cfg.DMSFQDN)))
}

func (s *Server) handleAppleMobileConfig(w http.ResponseWriter, r *http.Request) {
	email := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "email")))
	if err := dms.ValidateEmail(email); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_email", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/x-apple-aspen-config; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="mail-setup.mobileconfig"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(autoconfig.AppleMobileConfig(email, s.Cfg.DMSFQDN)))
}
