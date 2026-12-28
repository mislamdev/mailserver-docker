package handlers

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"mail-control-api/internal/auth"
	"mail-control-api/internal/config"
	"mail-control-api/internal/dms"
	"mail-control-api/internal/store"
)

// Server wires all HTTP handlers and core dependencies.
type Server struct {
	Cfg    *config.Config
	Logger *slog.Logger
	Store  *store.Store
	Files  *dms.ConfigFiles
	Exec   *dms.ExecClient
	Router chi.Router
}

// NewServer initializes the router, middleware stack, and Phase 2 base routes.
func NewServer(cfg *config.Config, logger *slog.Logger, st *store.Store, files *dms.ConfigFiles, execClient *dms.ExecClient) *Server {
	s := &Server{
		Cfg:    cfg,
		Logger: logger,
		Store:  st,
		Files:  files,
		Exec:   execClient,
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

	r.Route("/api/v1", func(r chi.Router) {
		// Public endpoints
		r.Get("/health", s.handleHealth)
		r.Get("/openapi.yaml", s.handleOpenAPI)

		// Authenticated endpoints
		r.Group(func(r chi.Router) {
			r.Use(authenticator.Authenticate)
			r.Use(auth.AuditMiddleware(st))

			// Superadmin / Domain Admin endpoints
			r.Group(func(r chi.Router) {
				r.Use(auth.RequireRoles(auth.RoleSuperAdmin, auth.RoleDomainAdmin))
				r.Get("/system/services", s.handleSystemServices)
			})

			// Superadmin-only endpoints
			r.Group(func(r chi.Router) {
				r.Use(auth.RequireRoles(auth.RoleSuperAdmin))
				r.Get("/audit-logs", s.handleAuditLogs)
			})
		})
	})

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
