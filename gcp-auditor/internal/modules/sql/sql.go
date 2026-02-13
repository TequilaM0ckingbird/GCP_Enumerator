package sql

import (
	"context"
	"encoding/json"
	"time"

	"gcp-auditor/internal/core"
	"gcp-auditor/internal/gcloud"
	"gcp-auditor/internal/modules/common"
	"gcp-auditor/internal/store"
)

type SQL struct{}

func New() SQL { return SQL{} }

var _ core.Module = SQL{}

func (SQL) ID() string   { return "sql" }
func (SQL) Name() string { return "SQL: public IP + open authorized networks" }
func (SQL) IsSlow() bool { return false }

type sqlInstance struct {
	Name   string `json:"name"`
	Region string `json:"region"`
	Settings struct {
		IPConfiguration struct {
			IPv4Enabled bool `json:"ipv4Enabled"`
			AuthorizedNetworks []struct {
				Value string `json:"value"`
			} `json:"authorizedNetworks"`
		} `json:"ipConfiguration"`
	} `json:"settings"`
}

func (SQL) Run(ctx context.Context, runner gcloud.Runner, scope core.Scope) (store.ResultBundle, error) {
	projects, err := common.DiscoverProjects(ctx, runner, scope)
	if err != nil {
		return store.ResultBundle{}, err
	}

	var out store.ResultBundle

	for _, projectID := range projects {
		common.Progress(ctx, "SQL: project "+projectID+" - listing Cloud SQL instances")
		res, err := runner.JSON(ctx, "sql", "instances", "list", "--project", projectID)
		if err != nil {
			out.Findings = append(out.Findings, diag(projectID, "SQL", "SQL_LIST_FAILED", err))
			continue
		}

		var insts []sqlInstance
		if err := json.Unmarshal(res.Stdout, &insts); err != nil {
			out.Findings = append(out.Findings, diag(projectID, "SQL", "SQL_PARSE_FAILED", err))
			continue
		}

		for _, s := range insts {
			openAny := false
			for _, n := range s.Settings.IPConfiguration.AuthorizedNetworks {
				if n.Value == "0.0.0.0/0" {
					openAny = true
					break
				}
			}
			if openAny {
				out.Findings = append(out.Findings, store.Finding{
					ProjectID:           projectID,
					Category:            "SQL",
					Rule:                "SQL_AUTH_NET_OPEN",
					ResourceType:        "CloudSQLInstance",
					ResourceName:        s.Name,
					Location:            s.Region,
					Status:              "OPEN",
					Detail:              "authorizedNetworks includes 0.0.0.0/0",
					RiskLevel:           "CRITICAL",
					WhyFinding:          "Cloud SQL authorizedNetworks includes 0.0.0.0/0 which allows access from anywhere.",
					ProposedRemediation: "Remove 0.0.0.0/0, restrict to approved IPs, or move to private IP + connector.",
					CreatedAt:           time.Now(),
				})
			}

			if s.Settings.IPConfiguration.IPv4Enabled {
				out.Findings = append(out.Findings, store.Finding{
					ProjectID:           projectID,
					Category:            "SQL",
					Rule:                "SQL_PUBLIC_IP_ENABLED",
					ResourceType:        "CloudSQLInstance",
					ResourceName:        s.Name,
					Location:            s.Region,
					Status:              "PUBLIC_IP",
					Detail:              "ipv4Enabled=true",
					RiskLevel:           "MEDIUM",
					WhyFinding:          "Cloud SQL has public IPv4 enabled, increasing exposure and brute-force risk.",
					ProposedRemediation: "Prefer private IP only, or strictly restrict networks and use Cloud SQL Auth Proxy/Connectors.",
					CreatedAt:           time.Now(),
				})
			} else {
				out.Findings = append(out.Findings, store.Finding{
					ProjectID:    projectID,
					Category:     "SQL",
					Rule:         "SQL_PUBLIC_IP_ENABLED",
					ResourceType: "CloudSQLInstance",
					ResourceName: s.Name,
					Location:     s.Region,
					Status:       "PRIVATE_ONLY",
					Detail:       "ipv4Enabled=false",
					RiskLevel:    "INFO",
					CreatedAt:    time.Now(),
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
