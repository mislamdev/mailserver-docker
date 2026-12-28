package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"mail-control-api/internal/store"
)

const (
	RoleSuperAdmin  = "superadmin"
	RoleDomainAdmin = "domain_admin"
	RoleMailboxUser = "mailbox_user"
)

type ctxKey struct{}

// Principal describes the authenticated caller stored in request context.
type Principal struct {
	Actor          string
	Role           string
	AllowedDomains []string
}

// CanAccessDomain returns true if the principal can manage the given domain.
func (p Principal) CanAccessDomain(domain string) bool {
	if p.Role == RoleSuperAdmin {
		return true
	}
	if p.Role == RoleDomainAdmin {
		return slices.Contains(p.AllowedDomains, strings.ToLower(domain))
	}
	return false
}

// FromContext extracts the authenticated Principal from the request context.
func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(Principal)
	return p, ok
}

// Authenticator verifies X-API-Key and Bearer JWT credentials.
type Authenticator struct {
	AdminAPIKey string
	JWTSecret   string
	Store       *store.Store
}

// Authenticate middleware validates credentials and attaches Principal to context.
func (a *Authenticator) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if key := strings.TrimSpace(r.Header.Get("X-API-Key")); key != "" {
			if a.AdminAPIKey != "" && subtle.ConstantTimeCompare([]byte(key), []byte(a.AdminAPIKey)) == 1 {
				ctx := context.WithValue(r.Context(), ctxKey{}, Principal{
					Actor: "admin-key",
					Role:  RoleSuperAdmin,
				})
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
			if a.Store != nil {
				if rec, err := a.Store.LookupAPIKey(r.Context(), key); err == nil {
					ctx := context.WithValue(r.Context(), ctxKey{}, Principal{
						Actor:          "key:" + rec.Name,
						Role:           rec.Role,
						AllowedDomains: rec.AllowedDomains,
					})
					next.ServeHTTP(w, r.WithContext(ctx))
					return
				}
			}
			writeAuthError(w, http.StatusUnauthorized, "unauthorized", "invalid API key")
			return
		}

		if authz := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(authz, "Bearer ") {
			token := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
			claims, err := VerifyJWT(token, a.JWTSecret)
			if err != nil {
				writeAuthError(w, http.StatusUnauthorized, "unauthorized", err.Error())
				return
			}
			ctx := context.WithValue(r.Context(), ctxKey{}, Principal{
				Actor:          claims.Subject,
				Role:           claims.Role,
				AllowedDomains: claims.AllowedDomains,
			})
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		writeAuthError(w, http.StatusUnauthorized, "unauthorized", "missing X-API-Key or Bearer token")
	})
}

// RequireRoles restricts a route to callers holding one of the allowed roles.
func RequireRoles(roles ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := FromContext(r.Context())
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
				return
			}
			if !slices.Contains(roles, p.Role) {
				writeAuthError(w, http.StatusForbidden, "forbidden", "insufficient permissions")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// AuditMiddleware logs every mutating HTTP request (POST/PUT/PATCH/DELETE) to SQLite.
func AuditMiddleware(st *store.Store) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
				next.ServeHTTP(w, r)
				return
			}
			rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(rec, r)

			if st == nil {
				return
			}
			actor, role := "anonymous", "none"
			if p, ok := FromContext(r.Context()); ok {
				actor, role = p.Actor, p.Role
			}
			_ = st.InsertAuditLog(r.Context(), store.AuditEntry{
				Actor:      actor,
				Role:       role,
				Action:     r.Method,
				Target:     r.URL.Path,
				StatusCode: rec.status,
				IP:         clientIP(r),
			})
		})
	}
}

// RateLimiter provides a lightweight per-IP fixed-window rate limiter.
type RateLimiter struct {
	mu      sync.Mutex
	limit   int
	windows map[string]*ipWindow
}

type ipWindow struct {
	count int
	reset time.Time
}

// NewRateLimiter creates a per-second rate limiter per client IP.
func NewRateLimiter(rps int) *RateLimiter {
	if rps <= 0 {
		rps = 30
	}
	return &RateLimiter{
		limit:   rps,
		windows: make(map[string]*ipWindow),
	}
}

// Middleware enforces the per-IP request rate limit.
func (rl *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		now := time.Now()

		rl.mu.Lock()
		win, ok := rl.windows[ip]
		if !ok || now.After(win.reset) {
			win = &ipWindow{count: 0, reset: now.Add(time.Second)}
			rl.windows[ip] = win
		}
		win.count++
		allowed := win.count <= rl.limit
		rl.mu.Unlock()

		if !allowed {
			writeAuthError(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// CORSMiddleware sets CORS headers for configured origins.
func CORSMiddleware(allowedOrigins []string) func(http.Handler) http.Handler {
	allowAll := slices.Contains(allowedOrigins, "*")
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			if origin != "" && (allowAll || slices.Contains(allowedOrigins, origin)) {
				if allowAll {
					w.Header().Set("Access-Control-Allow-Origin", "*")
				} else {
					w.Header().Set("Access-Control-Allow-Origin", origin)
					w.Header().Set("Vary", "Origin")
				}
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Key")
			}
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if first, _, ok := strings.Cut(xff, ","); ok {
			return strings.TrimSpace(first)
		}
		return strings.TrimSpace(xff)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeAuthError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"code":    code,
		"message": msg,
	})
}
