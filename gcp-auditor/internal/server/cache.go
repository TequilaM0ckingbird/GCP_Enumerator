package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"gcp-auditor/internal/store"
)

type cacheEntry struct {
	CreatedAt time.Time          `json:"created_at"`
	Key       string             `json:"key"`
	ModuleID  string             `json:"module_id"`
	ScopeKey  string             `json:"scope_key"`
	Result    store.ResultBundle `json:"result"`
}

type diskCache struct {
	dir string
}

func newDiskCache(dir string) *diskCache { return &diskCache{dir: dir} }

func (c *diskCache) ensureDir() error { return os.MkdirAll(c.dir, 0o755) }

func (c *diskCache) pathFor(key string) string { return filepath.Join(c.dir, key+".json") }

func stableHash(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (c *diskCache) load(key string) (*cacheEntry, error) {
	b, err := os.ReadFile(c.pathFor(key))
	if err != nil {
		return nil, err
	}
	var e cacheEntry
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, err
	}
	return &e, nil
}

func (c *diskCache) save(e cacheEntry) error {
	if err := c.ensureDir(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return err
	}
	tmp := c.pathFor(e.Key) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.pathFor(e.Key))
}

func (c *diskCache) isFresh(e *cacheEntry, ttl time.Duration) bool {
	if ttl <= 0 {
		return true
	}
	return time.Since(e.CreatedAt) <= ttl
}
