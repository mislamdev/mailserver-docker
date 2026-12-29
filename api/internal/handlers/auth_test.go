package handlers

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"mail-control-api/internal/auth"
	"mail-control-api/internal/config"
	"mail-control-api/internal/dms"
	"mail-control-api/internal/store"
)

func TestUsernamePasswordLoginTOTPAndSpecialTokenGeneration(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	hash, err := auth.HashPassword("AdminPass123!")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := st.CreateAdminUser(context.Background(), "admin", hash, auth.RoleSuperAdmin, nil); err != nil {
		t.Fatalf("CreateAdminUser: %v", err)
	}

	cfg := &config.Config{
		DMSFQDN:      "mail.example.com",
		JWTSecret:    "super-secret-jwt-key",
		CORSOrigins:  []string{"*"},
		RateLimitRPS: 100,
	}
	srv := NewServer(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), st, dms.NewConfigFiles(t.TempDir()), nil)

	// 1. Login with username + password
	rec := httptest.NewRecorder()
	srv.Router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"admin","password":"AdminPass123!"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	var loginResp struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &loginResp)
	if loginResp.AccessToken == "" {
		t.Fatal("expected non-empty JWT access_token")
	}

	// 2. Setup TOTP 2FA
	reqSetup := httptest.NewRequest(http.MethodPost, "/api/v1/auth/totp/setup", nil)
	reqSetup.Header.Set("Authorization", "Bearer "+loginResp.AccessToken)
	recSetup := httptest.NewRecorder()
	srv.Router.ServeHTTP(recSetup, reqSetup)
	if recSetup.Code != http.StatusOK {
		t.Fatalf("totp setup failed: %d %s", recSetup.Code, recSetup.Body.String())
	}
	var totpSetup struct {
		Secret     string `json:"secret"`
		OTPAuthURI string `json:"otpauth_uri"`
	}
	_ = json.Unmarshal(recSetup.Body.Bytes(), &totpSetup)
	if totpSetup.Secret == "" || !strings.HasPrefix(totpSetup.OTPAuthURI, "otpauth://totp/") {
		t.Fatalf("unexpected TOTP setup: %+v", totpSetup)
	}

	// 3. Verify & activate TOTP with live computed code
	code, err := auth.ComputeTOTP(totpSetup.Secret, time.Now())
	if err != nil {
		t.Fatalf("ComputeTOTP: %v", err)
	}
	reqVer := httptest.NewRequest(http.MethodPost, "/api/v1/auth/totp/verify",
		strings.NewReader(`{"code":"`+code+`"}`))
	reqVer.Header.Set("Authorization", "Bearer "+loginResp.AccessToken)
	recVer := httptest.NewRecorder()
	srv.Router.ServeHTTP(recVer, reqVer)
	if recVer.Code != http.StatusOK {
		t.Fatalf("totp verify failed: %d %s", recVer.Code, recVer.Body.String())
	}

	// 4. Login without TOTP now returns 401 totp_required
	recNoTOTP := httptest.NewRecorder()
	srv.Router.ServeHTTP(recNoTOTP, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"admin","password":"AdminPass123!"}`)))
	if recNoTOTP.Code != http.StatusUnauthorized || !strings.Contains(recNoTOTP.Body.String(), "totp_required") {
		t.Fatalf("expected totp_required, got %d %s", recNoTOTP.Code, recNoTOTP.Body.String())
	}

	// 5. Login WITH valid TOTP succeeds
	recWithTOTP := httptest.NewRecorder()
	srv.Router.ServeHTTP(recWithTOTP, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login",
		strings.NewReader(`{"username":"admin","password":"AdminPass123!","totp_code":"`+code+`"}`)))
	if recWithTOTP.Code != http.StatusOK {
		t.Fatalf("login with TOTP failed: %d %s", recWithTOTP.Code, recWithTOTP.Body.String())
	}

	// 6. Generate a special API token for mobile app & verify it authenticates
	reqTok := httptest.NewRequest(http.MethodPost, "/api/v1/auth/tokens",
		strings.NewReader(`{"name":"ios-app","role":"superadmin"}`))
	reqTok.Header.Set("Authorization", "Bearer "+loginResp.AccessToken)
	recTok := httptest.NewRecorder()
	srv.Router.ServeHTTP(recTok, reqTok)
	if recTok.Code != http.StatusCreated {
		t.Fatalf("create token failed: %d %s", recTok.Code, recTok.Body.String())
	}
	var tokResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(recTok.Body.Bytes(), &tokResp)
	if !strings.HasPrefix(tokResp.Token, "mc_live_") {
		t.Fatalf("expected mc_live_ prefix, got %q", tokResp.Token)
	}

	// Authenticate using the generated special token
	reqMe := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	reqMe.Header.Set("X-API-Key", tokResp.Token)
	recMe := httptest.NewRecorder()
	srv.Router.ServeHTTP(recMe, reqMe)
	if recMe.Code != http.StatusOK || !strings.Contains(recMe.Body.String(), `"actor":"key:ios-app"`) {
		t.Fatalf("special token auth failed: %d %s", recMe.Code, recMe.Body.String())
	}
}
