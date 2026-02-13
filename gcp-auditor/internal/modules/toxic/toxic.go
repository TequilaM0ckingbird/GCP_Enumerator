package toxic

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"gcp-auditor/internal/gcloud"
	"gcp-auditor/internal/core"
	"gcp-auditor/internal/store"
)

type Toxic struct{}

func New() Toxic { return Toxic{} }

// Ensure we satisfy the interface at compile time
var _ core.Module = Toxic{}

func (Toxic) ID() string   { return "toxic" }
func (Toxic) Name() string { return "Toxic combos and attack paths" }
func (Toxic) IsSlow() bool { return false }

var scaryRoles = []string{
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

type iamPolicy struct {
	Bindings []struct {
		Role    string   `json:"role"`
		Members []string `json:"members"`
	} `json:"bindings"`
}

type instance struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Zone    string `json:"zone"`
	ServiceAccounts []struct {
		Email  string   `json:"email"`
		Scopes []string `json:"scopes"`
	} `json:"serviceAccounts"`
	NetworkInterfaces []struct {
		AccessConfigs []struct {
			NatIP string `json:"natIP"`
		} `json:"accessConfigs"`
	} `json:"networkInterfaces"`
}

func (Toxic) Run(ctx context.Context, runner gcloud.Runner, scope core.Scope) (store.ResultBundle, error) {
	if fn, ok := core.Progress(ctx); ok { fn("Toxic: discovering projects") }
	projects, err := discoverProjects(ctx, runner, scope)
	if err != nil {
		return store.ResultBundle{}, err
	}
	if scope.MaxProjects > 0 && len(projects) > scope.MaxProjects {
		projects = projects[:scope.MaxProjects]
	}

	var bundle store.ResultBundle

	for _, projectID := range projects {
	if fn, ok := core.Progress(ctx); ok { fn("Toxic: project " + projectID + " - fetching IAM policy") }
		iamRes, err := runner.JSON(ctx, "projects", "get-iam-policy", projectID)
		if err != nil {
			bundle.Findings = append(bundle.Findings, diagFinding(projectID, "Toxic", "IAM_POLICY_FETCH_FAILED", err))
			continue
		}
		var pol iamPolicy
		if err := json.Unmarshal(iamRes.Stdout, &pol); err != nil {
			bundle.Findings = append(bundle.Findings, diagFinding(projectID, "Toxic", "IAM_POLICY_PARSE_FAILED", err))
			continue
		}
		saToRoles := projectSAHighPrivMap(pol)

		if fn, ok := core.Progress(ctx); ok { fn("Toxic: project " + projectID + " - listing instances") }
		instRes, err := runner.JSON(ctx, "compute", "instances", "list", "--project", projectID)
		if err != nil {
			bundle.Findings = append(bundle.Findings, diagFinding(projectID, "Toxic", "INSTANCES_FETCH_FAILED", err))
			continue
		}
		var insts []instance
		if err := json.Unmarshal(instRes.Stdout, &insts); err != nil {
			bundle.Findings = append(bundle.Findings, diagFinding(projectID, "Toxic", "INSTANCES_PARSE_FAILED", err))
			continue
		}

		for _, in := range insts {
			saEmail, scopes, publicIP := firstSA(in), firstScopes(in), firstPublicIP(in)
			if saEmail == "" {
				continue
			}
			roles := saToRoles[saEmail]
			if len(roles) == 0 {
				continue
			}

			risk := "HIGH"
			if strings.EqualFold(in.Status, "RUNNING") && publicIP != "" {
				risk = "CRITICAL"
			}
			if hasCloudPlatformScope(scopes) {
				risk = risk + "+GOD_SCOPE"
			}
			if contains(roles, "roles/iam.serviceAccountTokenCreator") {
				risk = risk + "+TOKEN_MINTING"
			}

			rolesStr := strings.Join(uniqueSorted(roles), ", ")
			detail := fmt.Sprintf("public_ip=%s; sa=%s; roles=[%s]; scopes=%s",
				emptyAs(publicIP, "no"),
				saEmail,
				rolesStr,
				emptyAs(strings.Join(scopes, "|"), "none"),
			)

			bundle.Findings = append(bundle.Findings, store.Finding{
				ProjectID:           projectID,
				Category:            "Toxic",
				Rule:                "TOXIC_COMBO",
				ResourceType:        "ComputeInstance",
				ResourceName:        in.Name,
				Location:            zoneShort(in.Zone),
				Status:              in.Status,
				Detail:              detail,
				RiskLevel:           risk,
				WhyFinding:          "Public VM plus a high-privilege service account and/or broad OAuth scopes increases blast radius.",
				ProposedRemediation: "Remove public IP or front with LB/IAP, reduce SA roles, avoid cloud-platform scope, split duties.",
				CreatedAt:           time.Now(),
			})

			// Graph edges for attack path visualization
			vmNode := fmt.Sprintf("vm:%s/%s", projectID, in.Name)
			saNode := fmt.Sprintf("sa:%s", saEmail)
			bundle.Edges = append(bundle.Edges, store.GraphEdge{FromID: vmNode, ToID: saNode, Label: "attached SA"})

			for _, r := range uniqueSorted(roles) {
				roleNode := fmt.Sprintf("role:%s", r)
				bundle.Edges = append(bundle.Edges, store.GraphEdge{FromID: saNode, ToID: roleNode, Label: "has role"})
				if r == "roles/iam.serviceAccountTokenCreator" {
					bundle.Edges = append(bundle.Edges, store.GraphEdge{FromID: roleNode, ToID: "cap:token_minting", Label: "enables"})
				}
				if r == "roles/owner" || r == "roles/editor" {
					bundle.Edges = append(bundle.Edges, store.GraphEdge{FromID: roleNode, ToID: "cap:project_wide_admin", Label: "enables"})
				}
			}
			if hasCloudPlatformScope(scopes) {
				bundle.Edges = append(bundle.Edges, store.GraphEdge{FromID: saNode, ToID: "cap:oauth_cloud_platform", Label: "scope"})
			}
			if publicIP != "" {
				bundle.Edges = append(bundle.Edges, store.GraphEdge{FromID: vmNode, ToID: "cap:internet_reachable", Label: "public IP"})
			}
		}
	}

	return bundle, nil
}

func discoverProjects(ctx context.Context, runner gcloud.Runner, scope core.Scope) ([]string, error) {
	if len(scope.ProjectIDs) > 0 {
		return scope.ProjectIDs, nil
	}

	filter := ""
	if strings.TrimSpace(scope.FolderID) != "" {
		filter = fmt.Sprintf("parent.type=folder parent.id=%s", strings.TrimSpace(scope.FolderID))
	}
	if strings.TrimSpace(scope.OrgID) != "" {
		filter = fmt.Sprintf("parent.type=organization parent.id=%s", strings.TrimSpace(scope.OrgID))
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
	return out, nil
}

func projectSAHighPrivMap(pol iamPolicy) map[string][]string {
	roleSet := map[string]bool{}
	for _, r := range scaryRoles {
		roleSet[r] = true
	}

	m := map[string][]string{}
	for _, b := range pol.Bindings {
		if !roleSet[b.Role] {
			continue
		}
		for _, mem := range b.Members {
			if strings.HasPrefix(mem, "serviceAccount:") {
				sa := strings.TrimPrefix(mem, "serviceAccount:")
				m[sa] = append(m[sa], b.Role)
			}
		}
	}
	for k := range m {
		m[k] = uniqueSorted(m[k])
	}
	return m
}

func firstSA(in instance) string {
	if len(in.ServiceAccounts) == 0 {
		return ""
	}
	return in.ServiceAccounts[0].Email
}

func firstScopes(in instance) []string {
	if len(in.ServiceAccounts) == 0 {
		return nil
	}
	return in.ServiceAccounts[0].Scopes
}

func hasCloudPlatformScope(scopes []string) bool {
	for _, s := range scopes {
		if strings.Contains(s, "auth/cloud-platform") {
			return true
		}
	}
	return false
}

func firstPublicIP(in instance) string {
	if len(in.NetworkInterfaces) == 0 {
		return ""
	}
	if len(in.NetworkInterfaces[0].AccessConfigs) == 0 {
		return ""
	}
	return in.NetworkInterfaces[0].AccessConfigs[0].NatIP
}

func zoneShort(z string) string {
	parts := strings.Split(z, "/")
	return parts[len(parts)-1]
}

func uniqueSorted(in []string) []string {
	set := map[string]struct{}{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		set[v] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func contains(arr []string, v string) bool {
	for _, a := range arr {
		if a == v {
			return true
		}
	}
	return false
}

func emptyAs(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}

func diagFinding(projectID, category, rule string, err error) store.Finding {
	return store.Finding{
		ProjectID:           projectID,
		Category:            category,
		Rule:                rule,
		ResourceType:        "Diagnostic",
		ResourceName:        projectID,
		Status:              "ERROR",
		Detail:              err.Error(),
		RiskLevel:           "INFO",
		ProposedRemediation: "Check gcloud auth, permissions, API enablement, or increase timeout.",
		CreatedAt:           time.Now(),
	}
}
