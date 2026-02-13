package disks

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

type Disks struct{}

func New() Disks { return Disks{} }

var _ core.Module = Disks{}

func (Disks) ID() string   { return "disks" }
func (Disks) Name() string { return "Encryption: disks missing CMEK" }
func (Disks) IsSlow() bool { return false }

type disk struct {
	Name string `json:"name"`
	Zone string `json:"zone"`
	DiskEncryptionKey struct {
		KMSKeyName string `json:"kmsKeyName"`
	} `json:"diskEncryptionKey"`
}

func (Disks) Run(ctx context.Context, runner gcloud.Runner, scope core.Scope) (store.ResultBundle, error) {
	projects, err := common.DiscoverProjects(ctx, runner, scope)
	if err != nil {
		return store.ResultBundle{}, err
	}

	var out store.ResultBundle

	for _, projectID := range projects {
		common.Progress(ctx, "Disks: project "+projectID+" - listing disks")
		res, err := runner.JSON(ctx, "compute", "disks", "list", "--project", projectID)
		if err != nil {
			out.Findings = append(out.Findings, diag(projectID, "Encryption", "DISKS_LIST_FAILED", err))
			continue
		}

		var disks []disk
		if err := json.Unmarshal(res.Stdout, &disks); err != nil {
			out.Findings = append(out.Findings, diag(projectID, "Encryption", "DISKS_PARSE_FAILED", err))
			continue
		}

		for _, d := range disks {
			kms := strings.TrimSpace(d.DiskEncryptionKey.KMSKeyName)
			if kms == "" {
				out.Findings = append(out.Findings, store.Finding{
					ProjectID:           projectID,
					Category:            "Encryption",
					Rule:                "DISK_NO_CMEK",
					ResourceType:        "ComputeDisk",
					ResourceName:        d.Name,
					Location:            common.ZoneShort(d.Zone),
					Status:              "NO_CMEK",
					Detail:              "Google-managed encryption only",
					RiskLevel:           "MEDIUM",
					WhyFinding:          "Disk does not use a customer-managed encryption key (CMEK).",
					ProposedRemediation: "Adopt CMEK where required, validate operational impact, ensure KMS governance.",
					CreatedAt:           time.Now(),
				})
			} else {
				out.Findings = append(out.Findings, store.Finding{
					ProjectID:    projectID,
					Category:     "Encryption",
					Rule:         "DISK_CMEK",
					ResourceType: "ComputeDisk",
					ResourceName: d.Name,
					Location:     common.ZoneShort(d.Zone),
					Status:       "CMEK",
					Detail:       "kmsKeyName=" + kms,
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
