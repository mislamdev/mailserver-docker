package handlers

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"mail-control-api/internal/auth"
	"mail-control-api/internal/config"
	"mail-control-api/internal/dms"
	"mail-control-api/internal/dns"
	"mail-control-api/internal/store"
	"mail-control-api/internal/webui"
)

// Server wires all HTTP handlers and core dependencies.
type Server struct {
	Cfg      *config.Config
	Logger   *slog.Logger
	Store    *store.Store
	Files    *dms.ConfigFiles
	Exec     *dms.ExecClient
	Resolver dns.Resolver
	Router   chi.Router
}

// NewServer initializes the router, middleware stack, and registered routes.
func NewServer(cfg *config.Config, logger *slog.Logger, st *store.Store, files *dms.ConfigFiles, execClient *dms.ExecClient) *Server {
	s := &Server{
		Cfg:      cfg,
		Logger:   logger,
		Store:    st,
		Files:    files,
		Exec:     execClient,
		Resolver: dns.DefaultResolver(),
	}

	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(middleware.Recoverer)
	r.Use(auth.CORSMiddleware(cfg.CORSOrigins))
	r.Use(auth.NewRateLimiter(cfg.RateLimitRPS).Middleware)

	authenticator := &auth.Authenticator{
		AdminAPIKey: cfg.AdminAPIKey,
		JWTSecret:   cfg.JWTSecret,
		Store:       st,
	}

	// Public well-known endpoints for MTA-STS & Mail Client Autoconfig/Autodiscover
	r.Get("/.well-known/mta-sts.txt", s.handleMTASTS)
	r.Get("/.well-known/autoconfig/mail/config-v1.1.xml", s.handleMozillaAutoconfig)
	r.Get("/autodiscover/autodiscover.xml", s.handleMicrosoftAutodiscover)
	r.Post("/autodiscover/autodiscover.xml", s.handleMicrosoftAutodiscover)

	r.Route("/api/v1", func(r chi.Router) {
		// Public endpoints
		r.Get("/health", s.handleHealth)
		r.Get("/openapi.yaml", s.handleOpenAPI)
		r.Post("/auth/login", s.handleAuthLogin)

		// Authenticated endpoints
		r.Group(func(r chi.Router) {
			r.Use(authenticator.Authenticate)
			r.Use(auth.AuditMiddleware(st))

			// Current session & TOTP 2FA self-management
			r.Get("/auth/me", s.handleAuthMe)
			r.Post("/auth/totp/setup", s.handleTOTPSetup)
			r.Post("/auth/totp/verify", s.handleTOTPVerify)
			r.Post("/auth/totp/disable", s.handleTOTPDisable)

			// Any authenticated user (RBAC enforced per-email inside handlers)
			r.Get("/mailboxes/{email}", s.handleGetMailbox)
			r.Patch("/mailboxes/{email}/password", s.handleUpdateMailboxPassword)
			r.Get("/mailboxes/{email}/mobileconfig", s.handleAppleMobileConfig)
			r.Get("/mailboxes/{email}/autoresponder", s.handleGetAutoResponder)
			r.Put("/mailboxes/{email}/autoresponder", s.handleUpdateAutoResponder)
			r.Get("/mailboxes/{email}/sieve", s.handleGetMailboxSieve)
			r.Put("/mailboxes/{email}/sieve", s.handleUpdateMailboxSieve)
			r.Post("/webmail/sso-token", s.handleWebmailSSOToken)

			// Superadmin / Domain Admin endpoints
			r.Group(func(r chi.Router) {
				r.Use(auth.RequireRoles(auth.RoleSuperAdmin, auth.RoleDomainAdmin))
				r.Get("/system/status", s.handleSystemStatus)
				r.Get("/system/services", s.handleSystemServices)
				r.Get("/system/summary", s.handleSystemSummary)
				r.Get("/system/logs/stream", s.handleStreamLogs)

				// Domains, DNS & DKIM
				r.Get("/domains", s.handleListDomains)
				r.Get("/domains/{domain}", s.handleGetDomain)
				r.Get("/domains/{domain}/dns", s.handleGetDomainDNS)
				r.Post("/domains/{domain}/dns/verify", s.handleVerifyDomainDNS)
				r.Post("/domains/{domain}/dkim/generate", s.handleGenerateDKIM)
				r.Post("/domains/{domain}/dkim/rotate", s.handleRotateDKIM)

				// Mailboxes, Quotas & Restrictions
				r.Get("/mailboxes", s.handleListMailboxes)
				r.Post("/mailboxes", s.handleCreateMailbox)
				r.Delete("/mailboxes/{email}", s.handleDeleteMailbox)
				r.Put("/mailboxes/{email}/quota", s.handleSetMailboxQuota)
				r.Post("/mailboxes/{email}/expunge", s.handleExpungeMailbox)
				r.Get("/mailboxes/{email}/restrictions", s.handleGetMailboxRestrictions)
				r.Put("/mailboxes/{email}/restrictions", s.handleUpdateMailboxRestrictions)

				// Aliases, Forwarders, Catch-All, Saved Destinations & Authorized Send-As
				r.Get("/aliases", s.handleListAliases)
				r.Post("/aliases", s.handleCreateAlias)
				r.Delete("/aliases", s.handleDeleteAlias)
				r.Put("/domains/{domain}/catchall", s.handleSetCatchAll)
				r.Delete("/domains/{domain}/catchall", s.handleDeleteCatchAll)
				r.Get("/destinations", s.handleListDestinations)
				r.Post("/destinations", s.handleCreateDestination)
				r.Delete("/destinations/{id}", s.handleDeleteDestination)
				r.Get("/senders", s.handleListSenders)
				r.Post("/senders", s.handleAddSender)
				r.Delete("/senders", s.handleDeleteSender)

				// Shared Mailboxes
				r.Get("/shares", s.handleListShares)
				r.Post("/shares", s.handleAddShare)
				r.Delete("/shares", s.handleDeleteShare)
			})

			// Superadmin-only endpoints
			r.Group(func(r chi.Router) {
				r.Use(auth.RequireRoles(auth.RoleSuperAdmin))
				r.Post("/domains", s.handleCreateDomain)
				r.Patch("/domains/{domain}", s.handleUpdateDomain)
				r.Delete("/domains/{domain}", s.handleDeleteDomain)
				r.Get("/aliases/regexp", s.handleListRegexpAliases)
				r.Post("/aliases/regexp", s.handleAddRegexpAlias)
				r.Get("/relays", s.handleListRelays)
				r.Post("/relays", s.handleAddRelay)
				r.Delete("/relays/{domain}", s.handleDeleteRelay)
				r.Get("/sieve/global/{position}", s.handleGetGlobalSieve)
				r.Put("/sieve/global/{position}", s.handleUpdateGlobalSieve)
				r.Get("/dovecot-masters", s.handleListMasters)
				r.Post("/dovecot-masters", s.handleAddMaster)
				r.Delete("/dovecot-masters/{username}", s.handleDeleteMaster)

				// Postfix Queue & Fail2ban
				r.Get("/queue", s.handleListQueue)
				r.Post("/queue/flush", s.handleFlushQueue)
				r.Delete("/queue/{id}", s.handleDeleteQueueItem)
				r.Get("/fail2ban", s.handleFail2banStatus)
				r.Get("/fail2ban/inspect/{ip}", s.handleInspectIP)
				r.Post("/fail2ban/ban", s.handleFail2banAction("ban"))
				r.Post("/fail2ban/unban", s.handleFail2banAction("unban"))
				r.Post("/fail2ban/ignore", s.handleFail2banAction("ignore"))
				r.Post("/fail2ban/consider", s.handleFail2banAction("consider"))

				r.Get("/system/ssl", s.handleGetSSLStatus)
				r.Post("/system/ssl/upload", s.handleUploadSSL)
				r.Post("/system/ssl/generate-self-signed", s.handleGenerateSelfSignedSSL)
				r.Get("/auth/users", s.handleListAdminUsers)
				r.Post("/auth/users", s.handleCreateAdminUser)
				r.Patch("/auth/users/{id}", s.handleUpdateAdminUser)
				r.Delete("/auth/users/{id}", s.handleDeleteAdminUser)
				r.Get("/auth/tokens", s.handleListTokens)
				r.Post("/auth/tokens", s.handleCreateToken)
				r.Delete("/auth/tokens/{id}", s.handleDeleteToken)
				r.Get("/audit-logs", s.handleAuditLogs)
			})
		})
	})

	// Embedded Web Admin Panel served at root (does not interfere with /api/v1/* or /.well-known/*)
	r.Handle("/*", webui.Handler())

	s.Router = r
	return s
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	dmsHealthy := false
	if s.Exec != nil {
		if ok, err := s.Exec.Healthcheck(r.Context()); err == nil {
			dmsHealthy = ok
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "ok",
		"dms_healthy": dmsHealthy,
		"timestamp":   time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	data, err := os.ReadFile(s.Cfg.OpenAPIPath)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "OpenAPI specification not found")
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleSystemServices(w http.ResponseWriter, r *http.Request) {
	if s.Exec == nil {
		writeError(w, http.StatusServiceUnavailable, "dms_unavailable", "DMS exec client not configured")
		return
	}
	services, err := s.Exec.SupervisorStatus(r.Context())
	if err != nil {
		s.Logger.Error("failed to query supervisor status", "error", err)
		writeError(w, http.StatusBadGateway, "dms_exec_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"services": services})
}

func (s *Server) handleAuditLogs(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			limit = n
		}
	}
	actor := r.URL.Query().Get("actor")
	entries, err := s.Store.ListAuditLogs(r.Context(), limit, actor)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"audit_logs": entries})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{
		"code":    code,
		"message": message,
	})
}

// urlParam returns a chi URL parameter after percent-decoding (e.g. `%40` -> `@`).
func urlParam(r *http.Request, key string) string {
	raw := chi.URLParam(r, key)
	if decoded, err := url.PathUnescape(raw); err == nil {
		raw = decoded
	}
	return strings.ToLower(strings.TrimSpace(raw))
}
