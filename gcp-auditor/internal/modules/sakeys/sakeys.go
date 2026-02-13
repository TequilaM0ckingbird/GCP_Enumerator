package sakeys

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"gcp-auditor/internal/core"
	"gcp-auditor/internal/gcloud"
	"gcp-auditor/internal/modules/common"
	"gcp-auditor/internal/store"
)

type SAKeys struct{}

func New() SAKeys { return SAKeys{} }

var _ core.Module = SAKeys{}

func (SAKeys) ID() string   { return "sa_keys" }
func (SAKeys) Name() string { return "IAM: user-managed service account keys (slow)" }
func (SAKeys) IsSlow() bool { return true }

type serviceAccount struct {
	Email string `json:"email"`
}

type saKey struct {
	Name           string `json:"name"`
	ValidAfterTime string `json:"validAfterTime"`
	Disabled       bool   `json:"disabled"`
}

func (SAKeys) Run(ctx context.Context, runner gcloud.Runner, scope core.Scope) (store.ResultBundle, error) {
	projects, err := common.DiscoverProjects(ctx, runner, scope)
	if err != nil {
		return store.ResultBundle{}, err
	}

	staleDays := scope.StaleKeyDays
	if staleDays <= 0 {
		staleDays = 90
	}

	var out store.ResultBundle

	for _, projectID := range projects {
		common.Progress(ctx, "SA Keys: project "+projectID+" - listing service accounts")
		saRes, err := runner.JSON(ctx, "iam", "service-accounts", "list", "--project", projectID)
		if err != nil {
			out.Findings = append(out.Findings, diag(projectID, "IAM", "SA_LIST_FAILED", err))
			continue
		}

		var sas []serviceAccount
		if err := json.Unmarshal(saRes.Stdout, &sas); err != nil {
			out.Findings = append(out.Findings, diag(projectID, "IAM", "SA_LIST_PARSE_FAILED", err))
			continue
		}

		for _, sa := range sas {
			if strings.TrimSpace(sa.Email) == "" {
				continue
			}

			common.Progress(ctx, "SA Keys: project "+projectID+" - "+sa.Email+" - listing user-managed keys")
			keyRes, err := runner.JSON(ctx,
				"iam", "service-accounts", "keys", "list",
				"--iam-account", sa.Email,
				"--project", projectID,
				"--managed-by", "user",
			)
			if err != nil {
				out.Findings = append(out.Findings, diag(projectID, "IAM", "SA_KEYS_LIST_FAILED", err))
				continue
			}

			var keys []saKey
			if err := json.Unmarshal(keyRes.Stdout, &keys); err != nil {
				out.Findings = append(out.Findings, diag(projectID, "IAM", "SA_KEYS_PARSE_FAILED", err))
				continue
			}

			for _, k := range keys {
				keyID := lastPart(k.Name)
				t, err := time.Parse(time.RFC3339Nano, k.ValidAfterTime)
				if err != nil {
					continue
				}
				ageDays := int(time.Since(t).Hours() / 24)

				if k.Disabled {
					out.Findings = append(out.Findings, store.Finding{
						ProjectID:    projectID,
						Category:     "IAM",
						Rule:         "SA_KEY_DISABLED",
						ResourceType: "ServiceAccountKey",
						ResourceName: keyID,
						Location:     "global",
						Status:       "DISABLED",
						Detail:       "sa=" + sa.Email + "; age_days=" + strconv.Itoa(ageDays) + "; managed=user",
						RiskLevel:    "LOW",
						CreatedAt:    time.Now(),
					})
					continue
				}

				if ageDays >= staleDays {
					out.Findings = append(out.Findings, store.Finding{
						ProjectID:           projectID,
						Category:            "IAM",
						Rule:                "SA_KEY_STALE_ACTIVE",
						ResourceType:        "ServiceAccountKey",
						ResourceName:        keyID,
						Location:            "global",
						Status:              "ACTIVE",
						Detail:              "sa=" + sa.Email + "; age_days=" + strconv.Itoa(ageDays) + "; managed=user",
						RiskLevel:           "HIGH",
						WhyFinding:          "Old active user-managed service account key increases theft and persistence risk.",
						ProposedRemediation: "Rotate/delete stale keys, migrate to Workload Identity Federation, restrict key creation, alert on key creation.",
						CreatedAt:           time.Now(),
					})
				} else {
					out.Findings = append(out.Findings, store.Finding{
						ProjectID:    projectID,
						Category:     "IAM",
						Rule:         "SA_KEY_STALE_ACTIVE",
						ResourceType: "ServiceAccountKey",
						ResourceName: keyID,
						Location:     "global",
						Status:       "ACTIVE",
						Detail:       "sa=" + sa.Email + "; age_days=" + strconv.Itoa(ageDays) + "; managed=user",
						RiskLevel:    "INFO",
						CreatedAt:    time.Now(),
					})
				}
			}
		}
	}

	return out, nil
}

func lastPart(s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	parts := strings.Split(s, "/")
	return parts[len(parts)-1]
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
