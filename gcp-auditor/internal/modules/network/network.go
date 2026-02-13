package network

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

type Network struct{}

func New() Network { return Network{} }

var _ core.Module = Network{}

func (Network) ID() string   { return "network" }
func (Network) Name() string { return "Network: VMs + public SSH firewall" }
func (Network) IsSlow() bool { return false }

type instance struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Zone   string `json:"zone"`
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

type firewallRule struct {
	Name         string   `json:"name"`
	Direction    string   `json:"direction"`
	SourceRanges []string `json:"sourceRanges"`
	Allowed      []struct {
		IPProtocol string   `json:"IPProtocol"`
		Ports      []string `json:"ports"`
	} `json:"allowed"`
}

func (Network) Run(ctx context.Context, runner gcloud.Runner, scope core.Scope) (store.ResultBundle, error) {
	projects, err := common.DiscoverProjects(ctx, runner, scope)
	if err != nil {
		return store.ResultBundle{}, err
	}

	var bundle store.ResultBundle

	for _, projectID := range projects {
		common.Progress(ctx, "Network: project "+projectID+" - listing instances")
		res, err := runner.JSON(ctx, "compute", "instances", "list", "--project", projectID)
		if err == nil {
			var insts []instance
			if json.Unmarshal(res.Stdout, &insts) == nil {
				for _, in := range insts {
					ip := ""
					if len(in.NetworkInterfaces) > 0 && len(in.NetworkInterfaces[0].AccessConfigs) > 0 {
						ip = in.NetworkInterfaces[0].AccessConfigs[0].NatIP
					}
					sa := ""
					scopes := ""
					if len(in.ServiceAccounts) > 0 {
						sa = in.ServiceAccounts[0].Email
						scopes = strings.Join(in.ServiceAccounts[0].Scopes, "|")
					}
					detail := "public_ip=" + emptyAs(ip, "no") + "; sa=" + emptyAs(sa, "none") + "; scopes=" + emptyAs(scopes, "none")
					bundle.Findings = append(bundle.Findings, store.Finding{
						ProjectID:    projectID,
						Category:     "Network",
						Rule:         "VM_INVENTORY",
						ResourceType: "ComputeInstance",
						ResourceName: in.Name,
						Location:     common.ZoneShort(in.Zone),
						Status:       in.Status,
						Detail:       detail,
						RiskLevel:    "INFO",
						CreatedAt:    time.Now(),
					})
				}
			}
		} else {
			bundle.Findings = append(bundle.Findings, diag(projectID, "Network", "INSTANCES_LIST_FAILED", err))
		}

		common.Progress(ctx, "Network: project "+projectID+" - listing firewall rules")
		fwRes, err := runner.JSON(ctx, "compute", "firewall-rules", "list", "--project", projectID)
		if err != nil {
			bundle.Findings = append(bundle.Findings, diag(projectID, "Network", "FIREWALL_LIST_FAILED", err))
			continue
		}

		var rules []firewallRule
		if err := json.Unmarshal(fwRes.Stdout, &rules); err != nil {
			bundle.Findings = append(bundle.Findings, diag(projectID, "Network", "FIREWALL_PARSE_FAILED", err))
			continue
		}

		for _, r := range rules {
			if strings.ToUpper(r.Direction) != "INGRESS" {
				continue
			}
			if !hasAny(r.SourceRanges, "0.0.0.0/0", "::/0") {
				continue
			}
			if !allowsTCP22(r.Allowed) {
				continue
			}

			bundle.Findings = append(bundle.Findings, store.Finding{
				ProjectID:           projectID,
				Category:            "Network",
				Rule:                "FW_SSH_OPEN",
				ResourceType:        "FirewallRule",
				ResourceName:        r.Name,
				Location:            "global",
				Status:              "OPEN",
				Detail:              "Ingress tcp:22 allowed from public internet",
				RiskLevel:           "HIGH",
				WhyFinding:          "Ingress firewall allows SSH (tcp:22) from the public internet.",
				ProposedRemediation: "Restrict SSH to IAP/VPN/bastion, remove 0.0.0.0/0 and ::/0, enforce OS Login + MFA.",
				CreatedAt:           time.Now(),
			})
		}
	}

	return bundle, nil
}

func allowsTCP22(allowed []struct {
	IPProtocol string   `json:"IPProtocol"`
	Ports      []string `json:"ports"`
}) bool {
	for _, a := range allowed {
		if strings.ToLower(a.IPProtocol) != "tcp" {
			continue
		}
		for _, p := range a.Ports {
			if p == "22" {
				return true
			}
		}
	}
	return false
}

func hasAny(arr []string, vals ...string) bool {
	set := map[string]struct{}{}
	for _, v := range vals {
		set[v] = struct{}{}
	}
	for _, a := range arr {
		if _, ok := set[a]; ok {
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
