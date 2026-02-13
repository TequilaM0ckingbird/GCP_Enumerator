package core

import (
	"context"

	"gcp-auditor/internal/gcloud"
	"gcp-auditor/internal/store"
)

type Scope struct {
	ProjectIDs        []string `json:"project_ids"`
	FolderID          string   `json:"folder_id"`
	OrgID             string   `json:"org_id"`
	IncludeSlow       bool     `json:"include_slow"`
	IncludeInherited  bool     `json:"include_inherited"`
	StaleKeyDays      int      `json:"stale_key_days"`
	MaxProjects       int      `json:"max_projects"`
}

type Module interface {
	ID() string
	Name() string
	IsSlow() bool
	Run(ctx context.Context, runner gcloud.Runner, scope Scope) (store.ResultBundle, error)
}

type Registry struct {
	m map[string]Module
}

func NewRegistry() *Registry { return &Registry{m: map[string]Module{}} }

func (r *Registry) Register(mod Module) { r.m[mod.ID()] = mod }

func (r *Registry) Get(id string) (Module, bool) {
	mod, ok := r.m[id]
	return mod, ok
}

func (r *Registry) List() []Module {
	out := make([]Module, 0, len(r.m))
	for _, m := range r.m {
		out = append(out, m)
	}
	return out
}
