package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os/exec"
	"sort"
	"strings"
	"time"
)

type discoveryResponse struct {
	Projects []string `json:"projects"`
	Folders  []string `json:"folders"`
	Orgs     []string `json:"orgs"`
	Note     string   `json:"note,omitempty"`
}

func (s *Server) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	projects, _ := gcloudLines(ctx, []string{"projects", "list", "--format=value(projectId)"})
	folders, _ := gcloudLines(ctx, []string{"resource-manager", "folders", "list", "--format=value(name)"})
	orgs, _ := gcloudLines(ctx, []string{"organizations", "list", "--format=value(name)"})

	projects = uniqSorted(projects)
	folders = uniqSorted(folders)
	orgs = uniqSorted(orgs)

	resp := discoveryResponse{
		Projects: projects,
		Folders:  folders,
		Orgs:     orgs,
	}

	if len(projects) == 0 {
		resp.Note = "No projects discovered. You may lack resourcemanager.projects.list or gcloud auth isn't set."
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func gcloudLines(ctx context.Context, args []string) ([]string, error) {
	cmd := exec.CommandContext(ctx, "gcloud", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	out := strings.TrimSpace(stdout.String())

	// If gcloud fails, return empty but include error for debugging upstream if needed.
	if err != nil {
		_ = stderr.String()
		return []string{}, err
	}

	if out == "" {
		return []string{}, nil
	}

	lines := strings.Split(out, "\n")
	var res []string
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		res = append(res, l)
	}
	return res, nil
}

func uniqSorted(in []string) []string {
	m := make(map[string]struct{}, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		m[v] = struct{}{}
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
