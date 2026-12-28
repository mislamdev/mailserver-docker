package dms

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ConfigFiles manages atomic, locked read/write access to /tmp/docker-mailserver.
type ConfigFiles struct {
	BaseDir string
}

// NewConfigFiles returns a ConfigFiles manager rooted at baseDir.
func NewConfigFiles(baseDir string) *ConfigFiles {
	return &ConfigFiles{BaseDir: filepath.Clean(baseDir)}
}

// ResolvePath joins relPath under BaseDir and prevents directory traversal.
func (c *ConfigFiles) ResolvePath(relPath string) (string, error) {
	cleanRel := filepath.Clean(relPath)
	if filepath.IsAbs(cleanRel) || strings.HasPrefix(cleanRel, "..") {
		return "", errors.New("path escapes DMS config directory")
	}
	full := filepath.Join(c.BaseDir, cleanRel)
	if full != c.BaseDir && !strings.HasPrefix(full, c.BaseDir+string(filepath.Separator)) {
		return "", errors.New("path escapes DMS config directory")
	}
	return full, nil
}

// WithLock acquires an exclusive lockfile in BaseDir before running fn.
// Stale locks older than 30 seconds are automatically cleared.
func (c *ConfigFiles) WithLock(ctx context.Context, fn func() error) error {
	if err := os.MkdirAll(c.BaseDir, 0o755); err != nil {
		return fmt.Errorf("ensure config dir: %w", err)
	}
	lockPath := filepath.Join(c.BaseDir, ".dms-api.lock")
	deadline := time.Now().Add(15 * time.Second)

	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
			_ = f.Close()
			defer os.Remove(lockPath)
			return fn()
		}
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("acquire lockfile: %w", err)
		}

		if info, statErr := os.Stat(lockPath); statErr == nil && time.Since(info.ModTime()) > 30*time.Second {
			_ = os.Remove(lockPath)
			continue
		}
		if time.Now().After(deadline) {
			return errors.New("timed out waiting for DMS config lock")
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// AtomicWriteFile writes data to a temporary file in the same directory, syncs it,
// and atomically renames it into place so DMS changedetector never reads a partial file.
func (c *ConfigFiles) AtomicWriteFile(relPath string, data []byte, perm os.FileMode) error {
	target, err := c.ResolvePath(relPath)
	if err != nil {
		return err
	}
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("atomic rename: %w", err)
	}
	cleanup = false
	return nil
}

// ReadLines reads non-empty, non-comment lines from a DMS config file.
// Returns an empty slice (no error) if the file does not exist yet.
func (c *ConfigFiles) ReadLines(relPath string) ([]string, error) {
	target, err := c.ResolvePath(relPath)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(target)
	if errors.Is(err, os.ErrNotExist) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	return lines, sc.Err()
}

// AccountEntry represents one line of postfix-accounts.cf (`email|{SHA512-CRYPT}...`).
type AccountEntry struct {
	Email  string
	Domain string
}

// ListAccounts parses postfix-accounts.cf.
func (c *ConfigFiles) ListAccounts() ([]AccountEntry, error) {
	lines, err := c.ReadLines("postfix-accounts.cf")
	if err != nil {
		return nil, err
	}
	out := make([]AccountEntry, 0, len(lines))
	for _, line := range lines {
		email, _, ok := strings.Cut(line, "|")
		if !ok || email == "" {
			continue
		}
		_, domain, _ := strings.Cut(strings.ToLower(email), "@")
		out = append(out, AccountEntry{
			Email:  strings.ToLower(strings.TrimSpace(email)),
			Domain: domain,
		})
	}
	return out, nil
}

// AliasEntry represents one line of postfix-virtual.cf (`source dest1,dest2`).
type AliasEntry struct {
	Source       string
	Destinations []string
	IsCatchAll   bool
}

// ListAliases parses postfix-virtual.cf.
func (c *ConfigFiles) ListAliases() ([]AliasEntry, error) {
	lines, err := c.ReadLines("postfix-virtual.cf")
	if err != nil {
		return nil, err
	}
	out := make([]AliasEntry, 0, len(lines))
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		src := strings.ToLower(fields[0])
		rawDest := strings.Join(fields[1:], ",")
		parts := strings.Split(rawDest, ",")
		dests := make([]string, 0, len(parts))
		for _, p := range parts {
			if d := strings.ToLower(strings.TrimSpace(p)); d != "" {
				dests = append(dests, d)
			}
		}
		out = append(out, AliasEntry{
			Source:       src,
			Destinations: dests,
			IsCatchAll:   strings.HasPrefix(src, "@"),
		})
	}
	return out, nil
}

// ListQuotas parses dovecot-quotas.cf (`email:quota`) into a map.
func (c *ConfigFiles) ListQuotas() (map[string]string, error) {
	lines, err := c.ReadLines("dovecot-quotas.cf")
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(lines))
	for _, line := range lines {
		email, quota, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		out[strings.ToLower(strings.TrimSpace(email))] = strings.TrimSpace(quota)
	}
	return out, nil
}
