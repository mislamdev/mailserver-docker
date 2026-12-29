package handlers

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	qrcode "github.com/skip2/go-qrcode"

	"mail-control-api/internal/auth"
	"mail-control-api/internal/store"
)

// handleAuthLogin authenticates an admin user with username + password (+ optional TOTP 2FA)
// and issues an HS256 JWT token valid for 12 hours.
func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	req.Username = strings.ToLower(strings.TrimSpace(req.Username))
	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "missing_credentials", "username and password are required")
		return
	}
	if s.Cfg.JWTSecret == "" {
		writeError(w, http.StatusServiceUnavailable, "jwt_unconfigured", "API_JWT_SECRET must be configured on the server")
		return
	}

	user, err := s.Store.GetAdminUserByUsername(r.Context(), req.Username)
	if err != nil || !auth.VerifyPassword(req.Password, user.PasswordHash) {
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}

	if user.TOTPEnabled {
		if strings.TrimSpace(req.TOTPCode) == "" {
			writeError(w, http.StatusUnauthorized, "totp_required", "6-digit TOTP authenticator code is required")
			return
		}
		if !auth.VerifyTOTP(user.TOTPSecret, req.TOTPCode, time.Now()) {
			writeError(w, http.StatusUnauthorized, "invalid_totp", "invalid TOTP code")
			return
		}
	}

	expiresAt := time.Now().UTC().Add(12 * time.Hour)
	token, err := auth.SignJWT(auth.Claims{
		Subject:        user.Username,
		Role:           user.Role,
		AllowedDomains: user.AllowedDomains,
		ExpiresAt:      expiresAt.Unix(),
	}, s.Cfg.JWTSecret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token_sign_failed", err.Error())
		return
	}

	_ = s.Store.UpdateAdminLastLogin(r.Context(), user.Username)
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": token,
		"token_type":   "Bearer",
		"expires_at":   expiresAt.Format(time.RFC3339),
		"user": map[string]any{
			"username":     user.Username,
			"role":         user.Role,
			"totp_enabled": user.TOTPEnabled,
		},
	})
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	resp := map[string]any{
		"actor":           p.Actor,
		"role":            p.Role,
		"allowed_domains": p.AllowedDomains,
		"totp_enabled":    false,
		"is_admin_user":   false,
	}
	if u, err := s.Store.GetAdminUserByUsername(r.Context(), p.Actor); err == nil {
		resp["totp_enabled"] = u.TOTPEnabled
		resp["is_admin_user"] = true
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleTOTPSetup generates a new TOTP secret and otpauth:// URI for the logged-in admin user.
func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	user, err := s.Store.GetAdminUserByUsername(r.Context(), p.Actor)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusBadRequest, "not_admin_user", "sign in with username and password to configure TOTP 2FA")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "totp_error", err.Error())
		return
	}
	// Store pending secret (totp_enabled stays false until verified)
	if err := s.Store.SetAdminTOTP(r.Context(), user.Username, secret, false); err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	issuer := "MailControl-" + s.Cfg.DMSFQDN
	uri := auth.OTPAuthURI(issuer, user.Username, secret)
	qrDataURL := ""
	if pngBytes, err := qrcode.Encode(uri, qrcode.Medium, 220); err == nil {
		qrDataURL = "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBytes)
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"secret":      secret,
		"otpauth_uri": uri,
		"qr_data_url": qrDataURL,
	})
}

// handleTOTPVerify confirms a 6-digit code and activates TOTP 2FA on the admin account.
func (s *Server) handleTOTPVerify(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	user, err := s.Store.GetAdminUserByUsername(r.Context(), p.Actor)
	if err != nil {
		writeError(w, http.StatusBadRequest, "not_admin_user", "admin user account not found")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	if user.TOTPSecret == "" {
		writeError(w, http.StatusBadRequest, "totp_not_initialized", "call POST /api/v1/auth/totp/setup first")
		return
	}
	if !auth.VerifyTOTP(user.TOTPSecret, req.Code, time.Now()) {
		writeError(w, http.StatusBadRequest, "invalid_totp", "invalid 6-digit TOTP code")
		return
	}
	if err := s.Store.SetAdminTOTP(r.Context(), user.Username, user.TOTPSecret, true); err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"totp_enabled": true})
}

// handleTOTPDisable disables TOTP 2FA after verifying current password and TOTP code.
func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	user, err := s.Store.GetAdminUserByUsername(r.Context(), p.Actor)
	if err != nil {
		writeError(w, http.StatusBadRequest, "not_admin_user", "admin user account not found")
		return
	}
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	if !auth.VerifyPassword(req.Password, user.PasswordHash) {
		writeError(w, http.StatusUnauthorized, "invalid_password", "password is incorrect")
		return
	}
	if user.TOTPEnabled && !auth.VerifyTOTP(user.TOTPSecret, req.Code, time.Now()) {
		writeError(w, http.StatusUnauthorized, "invalid_totp", "invalid TOTP code")
		return
	}
	if err := s.Store.SetAdminTOTP(r.Context(), user.Username, "", false); err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"totp_enabled": false})
}

// handleListTokens lists generated special API tokens (metadata only).
func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	keys, err := s.Store.ListAPIKeys(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": keys})
}

// handleCreateToken generates a new high-entropy special API token (`mc_live_...`)
// for mobile apps, Web Terminals, or automation, returning the raw token once.
func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name           string   `json:"name"`
		Role           string   `json:"role"`
		AllowedDomains []string `json:"allowed_domains"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "invalid_name", "token name is required")
		return
	}
	if req.Role == "" {
		req.Role = auth.RoleSuperAdmin
	}
	if req.Role != auth.RoleSuperAdmin && req.Role != auth.RoleDomainAdmin {
		writeError(w, http.StatusBadRequest, "invalid_role", "role must be superadmin or domain_admin")
		return
	}

	rawToken, err := auth.GenerateSpecialToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token_gen_failed", err.Error())
		return
	}

	rec, err := s.Store.CreateAPIKey(r.Context(), req.Name, rawToken, req.Role, req.AllowedDomains)
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "token_exists", "a token with that name already exists")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"token":  rawToken,
		"record": rec,
	})
}

// handleDeleteToken revokes a generated API token by ID.
func (s *Server) handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid token id")
		return
	}
	if err := s.Store.DeleteAPIKey(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "token not found")
		return
	} else if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// -----------------------------------------------------------------------------
// App / Panel User Management (superadmin-only)
// -----------------------------------------------------------------------------

func (s *Server) handleListAdminUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.Store.ListAdminUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleCreateAdminUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username       string   `json:"username"`
		Password       string   `json:"password"`
		Role           string   `json:"role"`
		AllowedDomains []string `json:"allowed_domains"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	req.Username = strings.ToLower(strings.TrimSpace(req.Username))
	if len(req.Username) < 3 || len(req.Username) > 64 || strings.ContainsAny(req.Username, " \t\r\n:") {
		writeError(w, http.StatusBadRequest, "invalid_username", "username must be 3-64 characters without spaces")
		return
	}
	if req.Role == "" {
		req.Role = auth.RoleDomainAdmin
	}
	if req.Role != auth.RoleSuperAdmin && req.Role != auth.RoleDomainAdmin {
		writeError(w, http.StatusBadRequest, "invalid_role", "role must be superadmin or domain_admin")
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_password", err.Error())
		return
	}

	user, err := s.Store.CreateAdminUser(r.Context(), req.Username, hash, req.Role, req.AllowedDomains)
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "user_exists", "username already exists")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, user)
}

func (s *Server) handleUpdateAdminUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid user id")
		return
	}
	existing, err := s.Store.GetAdminUserByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}

	var req struct {
		Role           *string  `json:"role"`
		AllowedDomains []string `json:"allowed_domains"`
		Active         *bool    `json:"active"`
		Password       string   `json:"password"`
		ResetTOTP      bool     `json:"reset_totp"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}

	role := existing.Role
	if req.Role != nil {
		if *req.Role != auth.RoleSuperAdmin && *req.Role != auth.RoleDomainAdmin {
			writeError(w, http.StatusBadRequest, "invalid_role", "role must be superadmin or domain_admin")
			return
		}
		role = *req.Role
	}
	domains := existing.AllowedDomains
	if req.AllowedDomains != nil {
		domains = req.AllowedDomains
	}
	active := existing.Active
	if req.Active != nil {
		p, _ := auth.FromContext(r.Context())
		if !*req.Active && strings.EqualFold(p.Actor, existing.Username) {
			writeError(w, http.StatusConflict, "cannot_disable_self", "cannot disable your own logged-in account")
			return
		}
		active = *req.Active
	}

	newHash := ""
	if req.Password != "" {
		h, err := auth.HashPassword(req.Password)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_password", err.Error())
			return
		}
		newHash = h
	}

	updated, err := s.Store.UpdateAdminUser(r.Context(), id, role, domains, active, newHash)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	if req.ResetTOTP {
		_ = s.Store.SetAdminTOTP(r.Context(), existing.Username, "", false)
		updated.TOTPEnabled = false
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteAdminUser(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid user id")
		return
	}
	target, err := s.Store.GetAdminUserByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	p, _ := auth.FromContext(r.Context())
	if strings.EqualFold(p.Actor, target.Username) {
		writeError(w, http.StatusConflict, "cannot_delete_self", "cannot delete your own logged-in account")
		return
	}
	if err := s.Store.DeleteAdminUser(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "store_error", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
