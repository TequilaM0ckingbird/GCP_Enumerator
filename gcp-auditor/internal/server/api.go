package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"math/rand"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"gcp-auditor/internal/core"
	"gcp-auditor/internal/gcloud"
	"gcp-auditor/internal/store"
)

func projectFromArgs(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--project" && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(a, "--project=") {
			return strings.TrimPrefix(a, "--project=")
		}
	}
	return ""
}

type Config struct {
	Addr   string
	Store  *store.MemoryStore
	Mods   *core.Registry
	Gcloud gcloud.Runner
}

type Server struct {
	Addr   string
	store  *store.MemoryStore
	mods   *core.Registry
	gcloud gcloud.Runner

	jobsMu sync.RWMutex
	jobs   map[string]*job
}

type job struct {
	ID        string
	StartedAt time.Time
	EndedAt   time.Time

	Done bool
	Err  string

	Lines []string
	Last  string

	Result store.ResultBundle

	cancel context.CancelFunc
}

func New(cfg Config) *Server {
	s := &Server{
		Addr:   cfg.Addr,
		store:  cfg.Store,
		mods:   cfg.Mods,
		gcloud: cfg.Gcloud,
		jobs:   map[string]*job{},
	}
	_ = s.preloadCacheIntoStore(".gcp-auditor-cache")
	s.attachInventoryHook()
	return s
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()

	mux.Handle("/", s.webHandler())

	mux.HandleFunc("/api/bundle", s.handleBundle)
	mux.HandleFunc("/api/inventory", s.handleInventory)
	mux.HandleFunc("/api/state", s.handleState)
	mux.HandleFunc("/inventory", s.handleInventoryPage)
	mux.HandleFunc("/api/modules", s.handleModules)
	mux.HandleFunc("/api/snapshot", s.handleSnapshot)
	mux.HandleFunc("/api/start", s.handleStart)
	mux.HandleFunc("/api/cancel", s.handleCancel)
	mux.HandleFunc("/api/progress", s.handleProgress)
	mux.HandleFunc("/api/job_results", s.handleJobResults)
	mux.HandleFunc("/api/discovery", s.handleDiscovery)
	mux.HandleFunc("/api/results", s.handleResults)
	mux.HandleFunc("/api/export.csv", s.handleExportCSV)

	return mux
}

func (s *Server) handleModules(w http.ResponseWriter, r *http.Request) {
	type mod struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Slow bool   `json:"slow"`
	}
	list := s.mods.List()
	out := make([]mod, 0, len(list))
	for _, m := range list {
		out = append(out, mod{ID: m.ID(), Name: m.Name(), Slow: m.IsSlow()})
	}
	writeJSON(w, out)
}

type runRequest struct {
	ResetResults     bool     `json:\"reset_results\"`
	ModuleIDs        []string `json:"module_ids"`
	ProjectIDs       string   `json:"project_ids"`
	FolderID         string   `json:"folder_id"`
	OrgID            string   `json:"org_id"`
	IncludeSlow      bool     `json:"include_slow"`
	IncludeInherited bool     `json:"include_inherited"`
	StaleKeyDays     int      `json:"stale_key_days"`
	MaxProjects      int      `json:"max_projects"`
	TimeoutSeconds   int      `json:"timeout_seconds"`
	Retries          int      `json:"retries"`

	UseCache       bool `json:"use_cache"`
	OverwriteCache bool `json:"overwrite_cache"`

	ReplaceResults  bool `json:\"replace_results\"` // if true, wipe existing findings/inventory before merging
	CacheTTLMinutes int  `json:"cache_ttl_minutes"`
}

func (s *Server) handleStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}

	var req runRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}

	if req.CacheTTLMinutes == 0 {
		req.CacheTTLMinutes = 60
	}
	// Backwards compatible: if UI doesn't send cache flags, default to use cache
	if !req.UseCache && !req.OverwriteCache {
		req.UseCache = true
	}

	jid := newJobID()
	j := &job{
		ID:        jid,
		StartedAt: time.Now(),
		Lines:     []string{},
		Last:      "Queued",
		Result:    store.ResultBundle{},
	}

	// Create cancellable context for this job
	ctx, cancel := context.WithCancel(context.Background())
	j.cancel = cancel

	s.jobsMu.Lock()
	s.jobs[jid] = j
	s.jobsMu.Unlock()

	go s.runJob(ctx, j, req)

	writeJSON(w, map[string]string{"job_id": jid})
}

func (s *Server) handleCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}

	jobID := strings.TrimSpace(r.URL.Query().Get("job_id"))
	if jobID == "" {
		http.Error(w, "missing job_id", http.StatusBadRequest)
		return
	}

	s.jobsMu.RLock()
	j, ok := s.jobs[jobID]
	s.jobsMu.RUnlock()
	if !ok {
		http.Error(w, "job not found", http.StatusNotFound)
		return
	}

	s.jobsMu.Lock()
	if !j.Done && j.cancel != nil {
		j.cancel()
		j.Last = "Cancel requested"
		j.Lines = append(j.Lines, time.Now().Format("15:04:05")+"  Cancel requested")
	}
	s.jobsMu.Unlock()

	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleProgress(w http.ResponseWriter, r *http.Request) {
	jobID := strings.TrimSpace(r.URL.Query().Get("job_id"))
	if jobID == "" {
		http.Error(w, "missing job_id", http.StatusBadRequest)
		return
	}

	s.jobsMu.RLock()
	j, ok := s.jobs[jobID]
	s.jobsMu.RUnlock()
	if !ok {
		http.Error(w, "job not found", http.StatusNotFound)
		return
	}

	type resp struct {
		JobID     string   `json:"job_id"`
		Done      bool     `json:"done"`
		Error     string   `json:"error"`
		Last      string   `json:"last"`
		LinesTail []string `json:"lines_tail"`
		StartedAt string   `json:"started_at"`
		EndedAt   string   `json:"ended_at"`
	}

	lines := j.Lines
	tail := lines
	if len(lines) > 50 {
		tail = lines[len(lines)-50:]
	}

	out := resp{
		JobID:     j.ID,
		Done:      j.Done,
		Error:     j.Err,
		Last:      j.Last,
		LinesTail: tail,
		StartedAt: j.StartedAt.Format(time.RFC3339),
	}
	if !j.EndedAt.IsZero() {
		out.EndedAt = j.EndedAt.Format(time.RFC3339)
	}

	writeJSON(w, out)
}

// Live results: this now returns partial results even while running.
func (s *Server) handleJobResults(w http.ResponseWriter, r *http.Request) {
	jobID := strings.TrimSpace(r.URL.Query().Get("job_id"))
	if jobID == "" {
		http.Error(w, "missing job_id", http.StatusBadRequest)
		return
	}

	s.jobsMu.RLock()
	j, ok := s.jobs[jobID]
	s.jobsMu.RUnlock()
	if !ok {
		http.Error(w, "job not found", http.StatusNotFound)
		return
	}

	type resp struct {
		Done   bool               `json:"done"`
		Error  string             `json:"error"`
		Result store.ResultBundle `json:"result"`
	}

	s.jobsMu.RLock()
	snap := cloneBundle(j.Result)
	done := j.Done
	err := j.Err
	s.jobsMu.RUnlock()

	writeJSON(w, resp{Done: done, Error: err, Result: snap})
}

func cloneBundle(b store.ResultBundle) store.ResultBundle {
	// Safe snapshot without relying on the concrete edge type.
	// JSON round-trip is fine here because bundles are modest in size.
	var out store.ResultBundle
	buf, _ := json.Marshal(b)
	_ = json.Unmarshal(buf, &out)
	return out
}

func (s *Server) runJob(ctx context.Context, j *job, req runRequest) {
	push := func(msg string) {
		s.jobsMu.Lock()
		defer s.jobsMu.Unlock()
		j.Last = msg
		j.Lines = append(j.Lines, time.Now().Format("15:04:05")+"  "+msg)
	}

	publish := func(bundle store.ResultBundle) {
		s.jobsMu.Lock()
		j.Result = cloneBundle(bundle)
		s.jobsMu.Unlock()
	}

	runner := s.gcloud
	if req.TimeoutSeconds > 0 {
		runner.Timeout = time.Duration(req.TimeoutSeconds) * time.Second
	}
	if req.Retries > 0 {
		runner.Retries = req.Retries
	}

	scope := core.Scope{
		ProjectIDs:       splitCSV(req.ProjectIDs),
		FolderID:         strings.TrimSpace(req.FolderID),
		OrgID:            strings.TrimSpace(req.OrgID),
		IncludeSlow:      req.IncludeSlow,
		IncludeInherited: req.IncludeInherited,
		StaleKeyDays:     req.StaleKeyDays,
		MaxProjects:      req.MaxProjects,
	}

	useCache := req.UseCache
	overwrite := req.OverwriteCache
	ttlMin := req.CacheTTLMinutes
	if ttlMin <= 0 {
		ttlMin = 60
	}
	cacheTTL := time.Duration(ttlMin) * time.Minute

	cacheDir := ".gcp-auditor-cache"
	cache := newDiskCache(cacheDir)
	_ = cache.ensureDir()

	scopeKey := stableHash(
		"projects="+strings.Join(scope.ProjectIDs, ","),
		"folder="+scope.FolderID,
		"org="+scope.OrgID,
		"slow="+boolStr(scope.IncludeSlow),
		"inherited="+boolStr(scope.IncludeInherited),
		"staleKeyDays="+intStr(scope.StaleKeyDays),
		"maxProjects="+intStr(scope.MaxProjects),
	)

	if req.ResetResults {
		if req.ReplaceResults {
			s.store.Reset()
		}
	}

	ctx = core.WithProgress(ctx, func(msg string) { push(msg) })

	push("Starting run")

	var combined store.ResultBundle
	publish(combined)

	for _, id := range req.ModuleIDs {
		select {
		case <-ctx.Done():
			s.finishCanceled(j, combined)
			push("Canceled")
			return
		default:
		}

		mod, ok := s.mods.Get(id)
		if !ok {
			push("Skipping unknown module: " + id)
			continue
		}
		if mod.IsSlow() && !scope.IncludeSlow {
			push("Skipping slow module (Include slow not set): " + id)
			continue
		}

		cacheKey := stableHash("module="+id, "scope="+scopeKey)

		if useCache && !overwrite {
			if ent, err := cache.load(cacheKey); err == nil && cache.isFresh(ent, cacheTTL) {
				push("Cache hit: " + mod.Name())
				combined.Findings = append(combined.Findings, ent.Result.Findings...)
				combined.Edges = append(combined.Edges, ent.Result.Edges...)
				publish(combined)
				continue
			}
		}

		push("Running module: " + mod.Name())
		bundle, err := mod.Run(ctx, runner, scope)
		if err != nil {
			if ctx.Err() != nil {
				s.finishCanceled(j, combined)
				push("Canceled")
				return
			}
			push("Module error: " + id + " | " + err.Error())
			combined.Findings = append(combined.Findings, store.Finding{
				Category:     "Diagnostic",
				Rule:         "MODULE_RUN_FAILED",
				ResourceType: "Module",
				ResourceName: id,
				Status:       "ERROR",
				Detail:       err.Error(),
				RiskLevel:    "INFO",
				CreatedAt:    time.Now(),
			})
			publish(combined)
			continue
		}

		combined.Findings = append(combined.Findings, bundle.Findings...)
		combined.Edges = append(combined.Edges, bundle.Edges...)
		push("Finished module: " + mod.Name())
		publish(combined)

		if useCache {
			_ = cache.save(cacheEntry{
				CreatedAt: time.Now(),
				Key:       cacheKey,
				ModuleID:  id,
				ScopeKey:  scopeKey,
				Result:    bundle,
			})
			push("Cached: " + mod.Name())
		}
	}

	s.store.Merge(combined, req.ReplaceResults)

	s.jobsMu.Lock()
	j.Result = cloneBundle(combined)
	j.Done = true
	j.Err = ""
	j.EndedAt = time.Now()
	s.jobsMu.Unlock()

	push("Run complete")
}

func (s *Server) finishCanceled(j *job, combined store.ResultBundle) {
	s.store.Add(combined)
	s.jobsMu.Lock()
	j.Result = cloneBundle(combined)
	j.Done = true
	j.Err = "canceled"
	j.EndedAt = time.Now()
	s.jobsMu.Unlock()
}

func (s *Server) handleResults(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.store.Snapshot())
}

func (s *Server) handleExportCSV(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", "attachment; filename=gcp_audit.csv")
	_ = s.store.WriteCSV(w)
}

func splitCSV(s string) []string {
	raw := strings.Split(s, ",")
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		v = strings.TrimSpace(v)
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func intStr(i int) string { return strconv.Itoa(i) }

func newJobID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	b := s.store.Bundle()
	_ = json.NewEncoder(w).Encode(map[string]any{"result": b})
}

func (s *Server) handleBundle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"result": s.store.BundleSnapshot(),
	})
}

func (s *Server) handleInventory(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"inventory": s.store.InventorySnapshot(),
	})
}

// Inventory page (separate from main UI)
func (s *Server) handleInventoryPage(w http.ResponseWriter, r *http.Request) {
	// Serve the static file from the same web dir you already use for index.html
	http.ServeFile(w, r, "internal/server/web/inventory.html")
}
