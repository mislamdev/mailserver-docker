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
