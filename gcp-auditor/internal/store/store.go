package store

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"sort"
	"sync"
	"time"
)

type Finding struct {
	ProjectID    string `json:"project_id"`
	Category     string `json:"category"`
	Rule         string `json:"rule"`
	ResourceType string `json:"resource_type"`
	ResourceName string `json:"resource_name"`
	Location     string `json:"location"`
	Status       string `json:"status"`
	Detail       string `json:"detail"`
	RiskLevel    string `json:"risk_level"`
	WhyFinding   string `json:"why_finding"`

	// Back-compat: modules already use ProposedRemediation
	ProposedRemediation string `json:"proposed_remediation"`

	CreatedAt time.Time `json:"created_at"`
	ModuleID  string    `json:"module_id,omitempty"`
	Source    string    `json:"source,omitempty"` // "live" or "cache"
}

// Back-compat: modules emit FromID/ToID, UI expects JSON fields "from"/"to"
type GraphEdge struct {
	FromID string `json:"from"`
	ToID   string `json:"to"`
	Label  string `json:"label"`
}

type InventoryItem struct {
	Kind string `json:"kind"`

	ProjectID    string    `json:"project_id"`
	ResourceType string    `json:"resource_type"`
	ResourceName string    `json:"resource_name"`
	Location     string    `json:"location"`
	FetchedAt    time.Time `json:"fetched_at"`
	ModuleID     string    `json:"module_id,omitempty"`
	Source       string    `json:"source,omitempty"` // "live" or "cache"`

	RawJSON      string `json:"raw_json"`
	PlainEnglish string `json:"plain_english"`
	StableID     string `json:"stable_id"`
}

type ResultBundle struct {
	Findings  []Finding       `json:"findings"`
	Edges     []GraphEdge     `json:"edges"`
	Inventory []InventoryItem `json:"inventory"`

	Generated time.Time `json:"generated_at"`

	ModuleID  string `json:"module_id,omitempty"`
	ScopeKey  string `json:"scope_key,omitempty"`
	FromCache bool   `json:"from_cache,omitempty"`
}

type MemoryStore struct {
	mu        sync.RWMutex
	findings  []Finding
	edges     []GraphEdge
	invIndex  map[string]int
	inventory []InventoryItem
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		invIndex: make(map[string]int),
	}
}

func (s *MemoryStore) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.findings = nil
	s.edges = nil
	s.inventory = nil
	s.invIndex = make(map[string]int)
}

// Merge adds bundle into the store. If replace is true, it wipes existing first.
func (s *MemoryStore) Merge(bundle ResultBundle, replace bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if replace {
		s.findings = nil
		s.edges = nil
		s.inventory = nil
		s.invIndex = make(map[string]int)
	}

	s.findings = append(s.findings, bundle.Findings...)
	s.edges = append(s.edges, bundle.Edges...)

	for _, it := range bundle.Inventory {
		if it.FetchedAt.IsZero() {
			it.FetchedAt = time.Now()
		}
		if it.StableID == "" {
			it.StableID = stableInvID(it)
		}
		if idx, ok := s.invIndex[it.StableID]; ok {
			s.inventory[idx] = it
		} else {
			s.invIndex[it.StableID] = len(s.inventory)
			s.inventory = append(s.inventory, it)
		}
	}
}

func stableInvID(it InventoryItem) string {
	return it.Kind + "|" + it.ProjectID + "|" + it.ResourceType + "|" + it.ResourceName + "|" + it.Location
}

// ---- Back-compat API (server expects these) ----

func (s *MemoryStore) Add(bundle ResultBundle) {
	s.Merge(bundle, false)
}

func (s *MemoryStore) Snapshot() ResultBundle {
	return s.BundleSnapshot()
}

func (s *MemoryStore) Bundle() ResultBundle {
	return s.BundleSnapshot()
}

func (s *MemoryStore) BundleSnapshot() ResultBundle {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := ResultBundle{
		Findings:  append([]Finding{}, s.findings...),
		Edges:     append([]GraphEdge{}, s.edges...),
		Inventory: append([]InventoryItem{}, s.inventory...),
		Generated: time.Now(),
	}

	sort.Slice(out.Inventory, func(i, j int) bool {
		a := out.Inventory[i]
		b := out.Inventory[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.ProjectID != b.ProjectID {
			return a.ProjectID < b.ProjectID
		}
		if a.ResourceType != b.ResourceType {
			return a.ResourceType < b.ResourceType
		}
		return a.ResourceName < b.ResourceName
	})

	return out
}

func (s *MemoryStore) InventorySnapshot() []InventoryItem {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]InventoryItem{}, s.inventory...)
}

func (s *MemoryStore) WriteCSV(w io.Writer) error {
	s.mu.RLock()
	defer s.mu.RUnlock()

	cw := csv.NewWriter(w)
	defer cw.Flush()

	// Header matches your UI columns closely
	_ = cw.Write([]string{
		"project_id", "category", "issue", "resource", "status", "risk_level", "evidence", "rule", "why_finding", "proposed_remediation", "created_at",
	})

	for _, f := range s.findings {
		resource := f.ResourceType + ":" + f.ResourceName
		_ = cw.Write([]string{
			f.ProjectID,
			f.Category,
			f.WhyFinding,
			resource,
			f.Status,
			f.RiskLevel,
			f.Detail,
			f.Rule,
			f.WhyFinding,
			f.ProposedRemediation,
			f.CreatedAt.Format(time.RFC3339),
		})
	}

	return cw.Error()
}

// Utility: compact JSON payloads before storing in inventory
func MustCompactJSON(raw string) string {
	var x any
	if err := json.Unmarshal([]byte(raw), &x); err != nil {
		return raw
	}
	b, err := json.Marshal(x)
	if err != nil {
		return raw
	}
	return string(b)
}
