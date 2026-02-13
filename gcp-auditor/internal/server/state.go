package server

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"

	"gcp-auditor/internal/store"
)

// preloadCacheIntoStore scans .gcp-auditor-cache and merges the newest entry per (module_id + scope_key)
// into the in-memory store, so the UI has state on page load.
//
// This reuses the cacheEntry struct that already exists in internal/server/cache.go.
func (s *Server) preloadCacheIntoStore(cacheDir string) error {
	st, err := os.Stat(cacheDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if !st.IsDir() {
		return nil
	}

	var entries []cacheEntry

	_ = filepath.WalkDir(cacheDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		var ce cacheEntry
		if err := json.Unmarshal(b, &ce); err != nil {
			return nil
		}
		if ce.ModuleID == "" || ce.ScopeKey == "" {
			return nil
		}

		// Mark source as cache (non-destructive)
		for i := range ce.Result.Findings {
			if ce.Result.Findings[i].Source == "" {
				ce.Result.Findings[i].Source = "cache"
			}
		}
		for i := range ce.Result.Inventory {
			if ce.Result.Inventory[i].Source == "" {
				ce.Result.Inventory[i].Source = "cache"

				if ce.Result.Inventory[i].FetchedAt.IsZero() {
					ce.Result.Inventory[i].FetchedAt = ce.CreatedAt
				}
			}

		}

		entries = append(entries, ce)
		return nil
	})

	type k struct{ m, s string }
	best := map[k]cacheEntry{}
	for _, e := range entries {
		kk := k{m: e.ModuleID, s: e.ScopeKey}
		cur, ok := best[kk]
		if !ok || e.CreatedAt.After(cur.CreatedAt) {
			best[kk] = e
		}
	}

	var keys []k
	for kk := range best {
		keys = append(keys, kk)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].s != keys[j].s {
			return keys[i].s < keys[j].s
		}
		return keys[i].m < keys[j].m
	})

	for _, kk := range keys {
		ce := best[kk]
		// Ensure bundle has Generated set
		if ce.Result.Generated.IsZero() {
			ce.Result.Generated = time.Now()
		}
		s.store.Merge(ce.Result, false)
	}

	return nil
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"result": s.store.BundleSnapshot(),
	})
}

// Compile-time sanity check to ensure store.ResultBundle exists
var _ store.ResultBundle
