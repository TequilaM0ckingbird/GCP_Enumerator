package owners

import (
	"context"
	"encoding/json"
	"time"

	"gcp-auditor/internal/core"
	"gcp-auditor/internal/gcloud"
	"gcp-auditor/internal/modules/common"
	"gcp-auditor/internal/store"
)

type Owners struct{}

func New() Owners { return Owners{} }

var _ core.Module = Owners{}

func (Owners) ID() string   { return "owners" }
func (Owners) Name() string { return "IAM: roles/owner members" }
func (Owners) IsSlow() bool { return false }

type policy struct {
	Bindings []struct {
		Role    string   `json:"role"`
		Members []string `json:"members"`
	} `json:"bindings"`
}

func (Owners) Run(ctx context.Context, runner gcloud.Runner, scope core.Scope) (store.ResultBundle, error) {
	projects, err := common.DiscoverProjects(ctx, runner, scope)
	if err != nil {
		return store.ResultBundle{}, err
	}

	var out store.ResultBundle

	for _, projectID := range projects {
		common.Progress(ctx, "Owners: project "+projectID+" - fetching IAM policy")
		res, err := runner.JSON(ctx, "projects", "get-iam-policy", projectID)
		if err != nil {
			out.Findings = append(out.Findings, diag(projectID, "IAM", "OWNERS_FETCH_FAILED", err))
			continue
		}

		var pol policy
		if err := json.Unmarshal(res.Stdout, &pol); err != nil {
			out.Findings = append(out.Findings, diag(projectID, "IAM", "OWNERS_PARSE_FAILED", err))
			continue
		}

		for _, b := range pol.Bindings {
			if b.Role != "roles/owner" {
				continue
			}
			for _, m := range b.Members {
				out.Findings = append(out.Findings, store.Finding{
					ProjectID:           projectID,
					Category:            "IAM",
					Rule:                "OWNER_MEMBER",
					ResourceType:        "OwnerBinding",
					ResourceName:        m,
					Location:            "project",
					Status:              "BOUND",
					Detail:              "roles/owner; source=project",
					RiskLevel:           "HIGH",
					WhyFinding:          "roles/owner grants broad admin access and should be minimized.",
					ProposedRemediation: "Minimize owners, move to narrower roles, keep break-glass minimal and monitored.",
					CreatedAt:           time.Now(),
				})
			}
		}
	}

	return out, nil
}

func diag(projectID, category, rule string, err error) store.Finding {
	return store.Finding{
		ProjectID:    projectID,
		Category:     category,
		Rule:         rule,
		ResourceType: "Diagnostic",
		ResourceName: projectID,
		Status:       "ERROR",
		Detail:       err.Error(),
		RiskLevel:    "INFO",
		CreatedAt:    time.Now(),
	}
}
