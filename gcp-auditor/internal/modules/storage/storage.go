package storage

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

type Storage struct{}

func New() Storage { return Storage{} }

var _ core.Module = Storage{}

func (Storage) ID() string   { return "storage" }
func (Storage) Name() string { return "Storage: GCS public access + PAP + UBLA" }
func (Storage) IsSlow() bool { return false }

type bucket struct {
	Name string `json:"name"`
	Location string `json:"location"`
	IAMConfiguration struct {
		UniformBucketLevelAccess struct {
			Enabled bool `json:"enabled"`
		} `json:"uniformBucketLevelAccess"`
		PublicAccessPrevention string `json:"publicAccessPrevention"`
	} `json:"iamConfiguration"`
}

type bucketPolicy struct {
	Bindings []struct {
		Role    string   `json:"role"`
		Members []string `json:"members"`
	} `json:"bindings"`
}

func (Storage) Run(ctx context.Context, runner gcloud.Runner, scope core.Scope) (store.ResultBundle, error) {
	projects, err := common.DiscoverProjects(ctx, runner, scope)
	if err != nil {
		return store.ResultBundle{}, err
	}

	var out store.ResultBundle

	for _, projectID := range projects {
		common.Progress(ctx, "Storage: project "+projectID+" - listing buckets")
		res, err := runner.JSON(ctx, "storage", "buckets", "list", "--project", projectID)
		if err != nil {
			out.Findings = append(out.Findings, diag(projectID, "Storage", "BUCKETS_LIST_FAILED", err))
			continue
		}

		var buckets []bucket
		if err := json.Unmarshal(res.Stdout, &buckets); err != nil {
			out.Findings = append(out.Findings, diag(projectID, "Storage", "BUCKETS_PARSE_FAILED", err))
			continue
		}

		for _, b := range buckets {
			if b.Name == "" {
				continue
			}

			common.Progress(ctx, "Storage: project "+projectID+" - bucket "+b.Name+" - fetching IAM policy")
			polRes, err := runner.JSON(ctx, "storage", "buckets", "get-iam-policy", "gs://"+b.Name)
			if err != nil {
				out.Findings = append(out.Findings, diag(projectID, "Storage", "BUCKET_IAM_FETCH_FAILED", err))
				continue
			}

			var pol bucketPolicy
			_ = json.Unmarshal(polRes.Stdout, &pol)

			publicRoles := publicBucketRoles(pol)
			if len(publicRoles) > 0 {
				out.Findings = append(out.Findings, store.Finding{
					ProjectID:           projectID,
					Category:            "Storage",
					Rule:                "BUCKET_PUBLIC_IAM",
					ResourceType:        "Bucket",
					ResourceName:        b.Name,
					Location:            emptyAs(b.Location, "unknown"),
					Status:              "PUBLIC",
					Detail:              "Public members (allUsers/allAuthenticatedUsers) detected; roles=[" + strings.Join(publicRoles, ", ") + "]",
					RiskLevel:           "HIGH",
					WhyFinding:          "Bucket IAM grants public access (allUsers/allAuthenticatedUsers).",
					ProposedRemediation: "Remove public members, enforce Public Access Prevention, use signed URLs or authenticated access.",
					CreatedAt:           time.Now(),
				})
			} else {
				out.Findings = append(out.Findings, store.Finding{
					ProjectID:    projectID,
					Category:     "Storage",
					Rule:         "BUCKET_PUBLIC_IAM",
					ResourceType: "Bucket",
					ResourceName: b.Name,
					Location:     emptyAs(b.Location, "unknown"),
					Status:       "OK",
					Detail:       "No public IAM members detected",
					RiskLevel:    "INFO",
					CreatedAt:    time.Now(),
				})
			}

			pap := strings.TrimSpace(b.IAMConfiguration.PublicAccessPrevention)
			if pap != "" && strings.ToLower(pap) != "enforced" {
				out.Findings = append(out.Findings, store.Finding{
					ProjectID:           projectID,
					Category:            "Storage",
					Rule:                "BUCKET_PAP_NOT_ENFORCED",
					ResourceType:        "Bucket",
					ResourceName:        b.Name,
					Location:            emptyAs(b.Location, "unknown"),
					Status:              "WEAK",
					Detail:              "publicAccessPrevention=" + pap,
					RiskLevel:           "MEDIUM",
					WhyFinding:          "Public Access Prevention is not enforced, increasing risk of accidental public exposure.",
					ProposedRemediation: "Set publicAccessPrevention=enforced and add policy-as-code guardrails.",
					CreatedAt:           time.Now(),
				})
			}

			if !b.IAMConfiguration.UniformBucketLevelAccess.Enabled {
				out.Findings = append(out.Findings, store.Finding{
					ProjectID:           projectID,
					Category:            "Storage",
					Rule:                "BUCKET_UBLA_DISABLED",
					ResourceType:        "Bucket",
					ResourceName:        b.Name,
					Location:            emptyAs(b.Location, "unknown"),
					Status:              "WEAK",
					Detail:              "uniformBucketLevelAccess.enabled=false",
					RiskLevel:           "MEDIUM",
					WhyFinding:          "Uniform bucket-level access is disabled which increases ACL drift risk.",
					ProposedRemediation: "Enable UBLA and migrate permissions to IAM.",
					CreatedAt:           time.Now(),
				})
			}
		}
	}

	return out, nil
}

func publicBucketRoles(pol bucketPolicy) []string {
	roles := map[string]struct{}{}
	for _, b := range pol.Bindings {
		if len(b.Members) == 0 {
			continue
		}
		pub := false
		for _, m := range b.Members {
			if m == "allUsers" || m == "allAuthenticatedUsers" {
				pub = true
				break
			}
		}
		if pub && strings.TrimSpace(b.Role) != "" {
			roles[b.Role] = struct{}{}
		}
	}
	out := make([]string, 0, len(roles))
	for r := range roles {
		out = append(out, r)
	}
	sortStrings(out)
	return out
}

func sortStrings(a []string) {
	for i := 0; i < len(a); i++ {
		for j := i + 1; j < len(a); j++ {
			if a[j] < a[i] {
				a[i], a[j] = a[j], a[i]
			}
		}
	}
}

func emptyAs(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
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
