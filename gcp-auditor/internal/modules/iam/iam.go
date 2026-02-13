package iam

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"gcp-auditor/internal/core"
	"gcp-auditor/internal/gcloud"
	"gcp-auditor/internal/modules/common"
	"gcp-auditor/internal/store"
)

type IAM struct{}

func New() IAM { return IAM{} }

var _ core.Module = IAM{}

func (IAM) ID() string   { return "iam" }
func (IAM) Name() string { return "IAM: high privilege bindings" }
func (IAM) IsSlow() bool { return false }

type policy struct {
	Bindings []struct {
		Role    string   `json:"role"`
		Members []string `json:"members"`
	} `json:"bindings"`
}

func (IAM) Run(ctx context.Context, runner gcloud.Runner, scope core.Scope) (store.ResultBundle, error) {
	projects, err := common.DiscoverProjects(ctx, runner, scope)
	if err != nil {
		return store.ResultBundle{}, err
	}

	scary := map[string]struct{}{}
	for _, r := range common.ScaryRoles {
		scary[r] = struct{}{}
	}

	var out store.ResultBundle

	for _, projectID := range projects {
		common.Progress(ctx, "IAM: project "+projectID+" - fetching IAM policy")
		res, err := runner.JSON(ctx, "projects", "get-iam-policy", projectID)
		if err != nil {
			out.Findings = append(out.Findings, diag(projectID, "IAM", "IAM_POLICY_FETCH_FAILED", err))
			continue
		}

		var pol policy
		if err := json.Unmarshal(res.Stdout, &pol); err != nil {
			out.Findings = append(out.Findings, diag(projectID, "IAM", "IAM_POLICY_PARSE_FAILED", err))
			continue
		}

		for _, b := range pol.Bindings {
			if _, ok := scary[b.Role]; !ok {
				continue
			}
			for _, m := range b.Members {
				if strings.TrimSpace(m) == "" {
					continue
				}
				out.Findings = append(out.Findings, store.Finding{
					ProjectID:           projectID,
					Category:            "IAM",
					Rule:                "IAM_HIGH_PRIV_BINDING",
					ResourceType:        "Binding",
					ResourceName:        m,
					Location:            "project",
					Status:              "BOUND",
					Detail:              "role=" + b.Role + "; source=project",
					RiskLevel:           "MEDIUM",
					WhyFinding:          "High-privilege IAM binding increases blast radius and privilege escalation risk.",
					ProposedRemediation: "Replace with least privilege, scope to groups, add IAM conditions/time-bounded access, monitor break-glass.",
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
