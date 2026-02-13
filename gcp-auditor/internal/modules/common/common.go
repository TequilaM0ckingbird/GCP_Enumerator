package common

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"gcp-auditor/internal/core"
	"gcp-auditor/internal/gcloud"
)

var ScaryRoles = []string{
	"roles/owner",
	"roles/editor",
	"roles/resourcemanager.projectIamAdmin",
	"roles/iam.securityAdmin",
	"roles/compute.admin",
	"roles/storage.admin",
	"roles/iam.serviceAccountAdmin",
	"roles/iam.serviceAccountUser",
	"roles/iam.serviceAccountTokenCreator",
	"roles/iam.workloadIdentityUser",
}

func DiscoverProjects(ctx context.Context, runner gcloud.Runner, scope core.Scope) ([]string, error) {
	if len(scope.ProjectIDs) > 0 {
		out := make([]string, 0, len(scope.ProjectIDs))
		for _, p := range scope.ProjectIDs {
			p = strings.TrimSpace(p)
			if p != "" {
				out = append(out, p)
			}
		}
		sort.Strings(out)
		return out, nil
	}

	filter := ""
	if strings.TrimSpace(scope.FolderID) != "" {
		filter = "parent.type=folder parent.id=" + strings.TrimSpace(scope.FolderID)
	} else if strings.TrimSpace(scope.OrgID) != "" {
		filter = "parent.type=organization parent.id=" + strings.TrimSpace(scope.OrgID)
	}

	args := []string{"projects", "list"}
	if filter != "" {
		args = append(args, "--filter", filter)
	}

	res, err := runner.JSON(ctx, args...)
	if err != nil {
		return nil, err
	}

	var arr []struct {
		ProjectID string `json:"projectId"`
	}
	if err := json.Unmarshal(res.Stdout, &arr); err != nil {
		return nil, err
	}

	out := make([]string, 0, len(arr))
	for _, p := range arr {
		if p.ProjectID != "" {
			out = append(out, p.ProjectID)
		}
	}
	sort.Strings(out)

	if scope.MaxProjects > 0 && len(out) > scope.MaxProjects {
		out = out[:scope.MaxProjects]
	}
	return out, nil
}

func ZoneShort(z string) string {
	parts := strings.Split(z, "/")
	return parts[len(parts)-1]
}

func Progress(ctx context.Context, msg string) {
	if fn, ok := core.Progress(ctx); ok {
		fn(msg)
	}
}
