package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("already exists")
)

// DomainRecord represents a managed mail domain in SQLite metadata.
type DomainRecord struct {
	Domain       string    `json:"domain"`
	Active       bool      `json:"active"`
	MaxMailboxes int       `json:"max_mailboxes"`
	MaxAliases   int       `json:"max_aliases"`
	DefaultQuota string    `json:"default_quota"`
	DKIMSelector string    `json:"dkim_selector,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// APIKeyRecord represents a stored API key (hashed with SHA-256).
type APIKeyRecord struct {
	ID             int64      `json:"id"`
	Name           string     `json:"name"`
	Role           string     `json:"role"`
	AllowedDomains []string   `json:"allowed_domains,omitempty"`
	Active         bool       `json:"active"`
	CreatedAt      time.Time  `json:"created_at"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
}

// AdminUserRecord represents a panel login account with optional TOTP 2FA.
type AdminUserRecord struct {
	ID             int64      `json:"id"`
	Username       string     `json:"username"`
	PasswordHash   string     `json:"-"`
	Role           string     `json:"role"`
	AllowedDomains []string   `json:"allowed_domains,omitempty"`
	TOTPSecret     string     `json:"-"`
	TOTPEnabled    bool       `json:"totp_enabled"`
	Active         bool       `json:"active"`
	CreatedAt      time.Time  `json:"created_at"`
	LastLoginAt    *time.Time `json:"last_login_at,omitempty"`
}

// AuditEntry records an administrative mutation against the API.
type AuditEntry struct {
	ID         int64     `json:"id"`
	Actor      string    `json:"actor"`
	Role       string    `json:"role"`
	Action     string    `json:"action"`
	Target     string    `json:"target"`
	StatusCode int       `json:"status_code"`
	IP         string    `json:"ip"`
	Details    string    `json:"details,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// SavedDestination represents a reusable forwarding destination email saved in SQLite.
type SavedDestination struct {
	ID        int64     `json:"id"`
	Email     string    `json:"email"`
	Label     string    `json:"label,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Store wraps the SQLite database connection.
type Store struct {
	db *sql.DB
}

// Open initializes SQLite with WAL mode and runs schema migrations.
func Open(dbPath string) (*Store, error) {
	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
			return nil, fmt.Errorf("create db directory: %w", err)
		}
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// SQLite works best with a single writer connection in WAL mode.
	db.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply pragma %q: %w", p, err)
		}
	}

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate sqlite: %w", err)
	}
	return s, nil
}

// Close closes the underlying database connection.
func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS domains (
	domain TEXT PRIMARY KEY,
	active INTEGER NOT NULL DEFAULT 1,
	max_mailboxes INTEGER NOT NULL DEFAULT 0,
	max_aliases INTEGER NOT NULL DEFAULT 0,
	default_quota TEXT NOT NULL DEFAULT '1G',
	dkim_selector TEXT NOT NULL DEFAULT 'mail',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL UNIQUE,
	key_hash TEXT NOT NULL UNIQUE,
	role TEXT NOT NULL,
	allowed_domains TEXT NOT NULL DEFAULT '',
	active INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL,
	last_used_at TEXT
);

CREATE TABLE IF NOT EXISTS admin_users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	role TEXT NOT NULL DEFAULT 'superadmin',
	allowed_domains TEXT NOT NULL DEFAULT '',
	totp_secret TEXT NOT NULL DEFAULT '',
	totp_enabled INTEGER NOT NULL DEFAULT 0,
	active INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL,
	last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	actor TEXT NOT NULL,
	role TEXT NOT NULL,
	action TEXT NOT NULL,
	target TEXT NOT NULL,
	status_code INTEGER NOT NULL,
	ip TEXT NOT NULL,
	details TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor ON audit_logs(actor);

CREATE TABLE IF NOT EXISTS saved_destinations (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	email TEXT NOT NULL UNIQUE,
	label TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
`
	_, err := s.db.Exec(schema)
	return err
}

// HashKey returns the hex-encoded SHA-256 hash of a raw API key.
func HashKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// CreateAPIKey inserts a new hashed API key.
func (s *Store) CreateAPIKey(ctx context.Context, name, rawKey, role string, allowedDomains []string) (*APIKeyRecord, error) {
	now := time.Now().UTC()
	joined := strings.Join(allowedDomains, ",")
	res, err := s.db.ExecContext(
		ctx,
		`INSERT INTO api_keys (name, key_hash, role, allowed_domains, active, created_at) VALUES (?, ?, ?, ?, 1, ?)`,
		name, HashKey(rawKey), role, joined, now.Format(time.RFC3339),
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, ErrConflict
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &APIKeyRecord{
		ID:             id,
		Name:           name,
		Role:           role,
		AllowedDomains: allowedDomains,
		Active:         true,
		CreatedAt:      now,
	}, nil
}

// LookupAPIKey finds an active API key by its raw value and updates last_used_at.
func (s *Store) LookupAPIKey(ctx context.Context, rawKey string) (*APIKeyRecord, error) {
	var (
		rec        APIKeyRecord
		domainsCSV string
		activeInt  int
		createdStr string
	)
	err := s.db.QueryRowContext(
		ctx,
		`SELECT id, name, role, allowed_domains, active, created_at FROM api_keys WHERE key_hash = ? AND active = 1`,
		HashKey(rawKey),
	).Scan(&rec.ID, &rec.Name, &rec.Role, &domainsCSV, &activeInt, &createdStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	rec.Active = activeInt == 1
	rec.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	if domainsCSV != "" {
		rec.AllowedDomains = strings.Split(domainsCSV, ",")
	}

	now := time.Now().UTC()
	_, _ = s.db.ExecContext(ctx, `UPDATE api_keys SET last_used_at = ? WHERE id = ?`, now.Format(time.RFC3339), rec.ID)
	rec.LastUsedAt = &now
	return &rec, nil
}

// ListAPIKeys returns all stored API tokens without exposing hashes.
func (s *Store) ListAPIKeys(ctx context.Context) ([]APIKeyRecord, error) {
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT id, name, role, allowed_domains, active, created_at, last_used_at FROM api_keys ORDER BY id DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]APIKeyRecord, 0)
	for rows.Next() {
		var (
			rec        APIKeyRecord
			domainsCSV string
			activeInt  int
			createdStr string
			lastUsed   sql.NullString
		)
		if err := rows.Scan(&rec.ID, &rec.Name, &rec.Role, &domainsCSV, &activeInt, &createdStr, &lastUsed); err != nil {
			return nil, err
		}
		rec.Active = activeInt == 1
		rec.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		if domainsCSV != "" {
			rec.AllowedDomains = strings.Split(domainsCSV, ",")
		}
		if lastUsed.Valid && lastUsed.String != "" {
			if t, err := time.Parse(time.RFC3339, lastUsed.String); err == nil {
				rec.LastUsedAt = &t
			}
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// DeleteAPIKey revokes and deletes an API key by ID.
func (s *Store) DeleteAPIKey(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM api_keys WHERE id = ?`, id)
	if err != nil {
		return err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// CreateAdminUser inserts a new panel login user.
func (s *Store) CreateAdminUser(ctx context.Context, username, passwordHash, role string, allowedDomains []string) (*AdminUserRecord, error) {
	now := time.Now().UTC()
	uname := strings.ToLower(strings.TrimSpace(username))
	joined := strings.Join(allowedDomains, ",")
	res, err := s.db.ExecContext(
		ctx,
		`INSERT INTO admin_users (username, password_hash, role, allowed_domains, totp_secret, totp_enabled, active, created_at)
		 VALUES (?, ?, ?, ?, '', 0, 1, ?)`,
		uname, passwordHash, role, joined, now.Format(time.RFC3339),
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, ErrConflict
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &AdminUserRecord{
		ID:             id,
		Username:       uname,
		PasswordHash:   passwordHash,
		Role:           role,
		AllowedDomains: allowedDomains,
		Active:         true,
		CreatedAt:      now,
	}, nil
}

// GetAdminUserByUsername fetches an active admin user by username.
func (s *Store) GetAdminUserByUsername(ctx context.Context, username string) (*AdminUserRecord, error) {
	var (
		u          AdminUserRecord
		domainsCSV string
		totpInt    int
		activeInt  int
		createdStr string
		lastLogin  sql.NullString
	)
	err := s.db.QueryRowContext(
		ctx,
		`SELECT id, username, password_hash, role, allowed_domains, totp_secret, totp_enabled, active, created_at, last_login_at
		 FROM admin_users WHERE username = ? AND active = 1`,
		strings.ToLower(strings.TrimSpace(username)),
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &domainsCSV, &u.TOTPSecret, &totpInt, &activeInt, &createdStr, &lastLogin)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	u.TOTPEnabled = totpInt == 1
	u.Active = activeInt == 1
	u.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	if domainsCSV != "" {
		u.AllowedDomains = strings.Split(domainsCSV, ",")
	}
	if lastLogin.Valid && lastLogin.String != "" {
		if t, err := time.Parse(time.RFC3339, lastLogin.String); err == nil {
			u.LastLoginAt = &t
		}
	}
	return &u, nil
}

// CountAdminUsers returns total number of admin users.
func (s *Store) CountAdminUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_users`).Scan(&n)
	return n, err
}

// UpdateAdminLastLogin stamps last_login_at for an admin user.
func (s *Store) UpdateAdminLastLogin(ctx context.Context, username string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE admin_users SET last_login_at = ? WHERE username = ?`,
		time.Now().UTC().Format(time.RFC3339), strings.ToLower(strings.TrimSpace(username)))
	return err
}

// SetAdminTOTP updates the TOTP secret and enabled state for an admin user.
func (s *Store) SetAdminTOTP(ctx context.Context, username, secret string, enabled bool) error {
	en := 0
	if enabled {
		en = 1
	}
	res, err := s.db.ExecContext(ctx, `UPDATE admin_users SET totp_secret = ?, totp_enabled = ? WHERE username = ?`,
		secret, en, strings.ToLower(strings.TrimSpace(username)))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListAdminUsers returns all panel/app users ordered by ID.
func (s *Store) ListAdminUsers(ctx context.Context) ([]AdminUserRecord, error) {
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT id, username, role, allowed_domains, totp_enabled, active, created_at, last_login_at
		 FROM admin_users ORDER BY id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]AdminUserRecord, 0)
	for rows.Next() {
		var (
			u          AdminUserRecord
			domainsCSV string
			totpInt    int
			activeInt  int
			createdStr string
			lastLogin  sql.NullString
		)
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &domainsCSV, &totpInt, &activeInt, &createdStr, &lastLogin); err != nil {
			return nil, err
		}
		u.TOTPEnabled = totpInt == 1
		u.Active = activeInt == 1
		u.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		if domainsCSV != "" {
			u.AllowedDomains = strings.Split(domainsCSV, ",")
		}
		if lastLogin.Valid && lastLogin.String != "" {
			if t, err := time.Parse(time.RFC3339, lastLogin.String); err == nil {
				u.LastLoginAt = &t
			}
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// GetAdminUserByID fetches an admin user (active or inactive) by ID.
func (s *Store) GetAdminUserByID(ctx context.Context, id int64) (*AdminUserRecord, error) {
	var (
		u          AdminUserRecord
		domainsCSV string
		totpInt    int
		activeInt  int
		createdStr string
		lastLogin  sql.NullString
	)
	err := s.db.QueryRowContext(
		ctx,
		`SELECT id, username, password_hash, role, allowed_domains, totp_secret, totp_enabled, active, created_at, last_login_at
		 FROM admin_users WHERE id = ?`,
		id,
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &domainsCSV, &u.TOTPSecret, &totpInt, &activeInt, &createdStr, &lastLogin)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	u.TOTPEnabled = totpInt == 1
	u.Active = activeInt == 1
	u.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	if domainsCSV != "" {
		u.AllowedDomains = strings.Split(domainsCSV, ",")
	}
	if lastLogin.Valid && lastLogin.String != "" {
		if t, err := time.Parse(time.RFC3339, lastLogin.String); err == nil {
			u.LastLoginAt = &t
		}
	}
	return &u, nil
}

// UpdateAdminUser updates role, allowed domains, active state, and optionally password hash.
func (s *Store) UpdateAdminUser(ctx context.Context, id int64, role string, allowedDomains []string, active bool, newPasswordHash string) (*AdminUserRecord, error) {
	existing, err := s.GetAdminUserByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if role != "" {
		existing.Role = role
	}
	existing.AllowedDomains = allowedDomains
	existing.Active = active
	if newPasswordHash != "" {
		existing.PasswordHash = newPasswordHash
	}
	activeInt := 0
	if existing.Active {
		activeInt = 1
	}
	_, err = s.db.ExecContext(
		ctx,
		`UPDATE admin_users SET role = ?, allowed_domains = ?, active = ?, password_hash = ? WHERE id = ?`,
		existing.Role, strings.Join(existing.AllowedDomains, ","), activeInt, existing.PasswordHash, id,
	)
	if err != nil {
		return nil, err
	}
	return existing, nil
}

// DeleteAdminUser removes a panel/app user by ID.
func (s *Store) DeleteAdminUser(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM admin_users WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// CreateSavedDestination stores a reusable forwarding destination address.
func (s *Store) CreateSavedDestination(ctx context.Context, email, label string) (*SavedDestination, error) {
	now := time.Now().UTC()
	e := strings.ToLower(strings.TrimSpace(email))
	l := strings.TrimSpace(label)
	res, err := s.db.ExecContext(
		ctx,
		`INSERT INTO saved_destinations (email, label, created_at) VALUES (?, ?, ?)`,
		e, l, now.Format(time.RFC3339),
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, ErrConflict
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	return &SavedDestination{ID: id, Email: e, Label: l, CreatedAt: now}, nil
}

// ListSavedDestinations returns all saved forwarding destination addresses.
func (s *Store) ListSavedDestinations(ctx context.Context) ([]SavedDestination, error) {
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT id, email, label, created_at FROM saved_destinations ORDER BY email ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]SavedDestination, 0)
	for rows.Next() {
		var (
			d          SavedDestination
			createdStr string
		)
		if err := rows.Scan(&d.ID, &d.Email, &d.Label, &createdStr); err != nil {
			return nil, err
		}
		d.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		out = append(out, d)
	}
	return out, rows.Err()
}

// DeleteSavedDestination removes a saved destination by ID.
func (s *Store) DeleteSavedDestination(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM saved_destinations WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// CreateDomain registers a new managed mail domain.
func (s *Store) CreateDomain(ctx context.Context, d DomainRecord) (*DomainRecord, error) {
	now := time.Now().UTC()
	if d.DefaultQuota == "" {
		d.DefaultQuota = "1G"
	}
	if d.DKIMSelector == "" {
		d.DKIMSelector = "mail"
	}
	activeInt := 0
	if d.Active {
		activeInt = 1
	}
	_, err := s.db.ExecContext(
		ctx,
		`INSERT INTO domains (domain, active, max_mailboxes, max_aliases, default_quota, dkim_selector, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		strings.ToLower(d.Domain), activeInt, d.MaxMailboxes, d.MaxAliases, d.DefaultQuota, d.DKIMSelector,
		now.Format(time.RFC3339), now.Format(time.RFC3339),
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") || strings.Contains(err.Error(), "PRIMARY KEY") {
			return nil, ErrConflict
		}
		return nil, err
	}
	d.Domain = strings.ToLower(d.Domain)
	d.CreatedAt = now
	d.UpdatedAt = now
	return &d, nil
}

// GetDomain fetches a single domain record.
func (s *Store) GetDomain(ctx context.Context, domain string) (*DomainRecord, error) {
	var (
		d          DomainRecord
		activeInt  int
		createdStr string
		updatedStr string
	)
	err := s.db.QueryRowContext(
		ctx,
		`SELECT domain, active, max_mailboxes, max_aliases, default_quota, dkim_selector, created_at, updated_at
		 FROM domains WHERE domain = ?`,
		strings.ToLower(domain),
	).Scan(&d.Domain, &activeInt, &d.MaxMailboxes, &d.MaxAliases, &d.DefaultQuota, &d.DKIMSelector, &createdStr, &updatedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	d.Active = activeInt == 1
	d.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	d.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
	return &d, nil
}

// ListDomains returns all registered domains ordered alphabetically.
func (s *Store) ListDomains(ctx context.Context) ([]DomainRecord, error) {
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT domain, active, max_mailboxes, max_aliases, default_quota, dkim_selector, created_at, updated_at
		 FROM domains ORDER BY domain ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DomainRecord
	for rows.Next() {
		var (
			d          DomainRecord
			activeInt  int
			createdStr string
			updatedStr string
		)
		if err := rows.Scan(&d.Domain, &activeInt, &d.MaxMailboxes, &d.MaxAliases, &d.DefaultQuota, &d.DKIMSelector, &createdStr, &updatedStr); err != nil {
			return nil, err
		}
		d.Active = activeInt == 1
		d.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		d.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
		out = append(out, d)
	}
	return out, rows.Err()
}

// DeleteDomain removes a domain from SQLite metadata.
func (s *Store) DeleteDomain(ctx context.Context, domain string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM domains WHERE domain = ?`, strings.ToLower(domain))
	if err != nil {
		return err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateDomain updates mutable domain settings (limits, quota, active flag, DKIM selector).
func (s *Store) UpdateDomain(ctx context.Context, d DomainRecord) (*DomainRecord, error) {
	existing, err := s.GetDomain(ctx, d.Domain)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	activeInt := 0
	if d.Active {
		activeInt = 1
	}
	if d.DefaultQuota == "" {
		d.DefaultQuota = existing.DefaultQuota
	}
	if d.DKIMSelector == "" {
		d.DKIMSelector = existing.DKIMSelector
	}
	_, err = s.db.ExecContext(
		ctx,
		`UPDATE domains
		 SET active = ?, max_mailboxes = ?, max_aliases = ?, default_quota = ?, dkim_selector = ?, updated_at = ?
		 WHERE domain = ?`,
		activeInt, d.MaxMailboxes, d.MaxAliases, d.DefaultQuota, d.DKIMSelector,
		now.Format(time.RFC3339), existing.Domain,
	)
	if err != nil {
		return nil, err
	}
	d.Domain = existing.Domain
	d.CreatedAt = existing.CreatedAt
	d.UpdatedAt = now
	return &d, nil
}

// InsertAuditLog records an audit log entry.
func (s *Store) InsertAuditLog(ctx context.Context, entry AuditEntry) error {
	now := time.Now().UTC()
	if !entry.CreatedAt.IsZero() {
		now = entry.CreatedAt.UTC()
	}
	_, err := s.db.ExecContext(
		ctx,
		`INSERT INTO audit_logs (actor, role, action, target, status_code, ip, details, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.Actor, entry.Role, entry.Action, entry.Target, entry.StatusCode, entry.IP, entry.Details, now.Format(time.RFC3339),
	)
	return err
}

// ListAuditLogs retrieves recent audit entries, optionally filtered by actor.
func (s *Store) ListAuditLogs(ctx context.Context, limit int, actor string) ([]AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}

	var (
		rows *sql.Rows
		err  error
	)
	if actor != "" {
		rows, err = s.db.QueryContext(
			ctx,
			`SELECT id, actor, role, action, target, status_code, ip, details, created_at
			 FROM audit_logs WHERE actor = ? ORDER BY id DESC LIMIT ?`,
			actor, limit,
		)
	} else {
		rows, err = s.db.QueryContext(
			ctx,
			`SELECT id, actor, role, action, target, status_code, ip, details, created_at
			 FROM audit_logs ORDER BY id DESC LIMIT ?`,
			limit,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]AuditEntry, 0)
	for rows.Next() {
		var (
			e          AuditEntry
			createdStr string
		)
		if err := rows.Scan(&e.ID, &e.Actor, &e.Role, &e.Action, &e.Target, &e.StatusCode, &e.IP, &e.Details, &createdStr); err != nil {
			return nil, err
		}
		e.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		out = append(out, e)
	}
	return out, rows.Err()
}
