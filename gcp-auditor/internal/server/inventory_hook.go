package server

import (
	"encoding/json"
	"strings"
	"time"

	"gcp-auditor/internal/store"
)

// attachInventoryHook captures JSON-producing gcloud calls and stores them as InventoryItems.
// It explodes list outputs into one InventoryItem per resource element (so Inventory is useful).
func (s *Server) attachInventoryHook() {
	// Runner.JSON always adds "--format=json", so stdout is JSON for these calls.
	s.gcloud.OnJSON = func(args []string, stdout string) {
		items := explodeInventory(args, stdout)
		if len(items) == 0 {
			return
		}
		s.store.Merge(store.ResultBundle{
			Inventory: items,
			Generated: time.Now(),
		}, false)
	}
}

func explodeInventory(args []string, stdout string) []store.InventoryItem {
	trim := strings.TrimSpace(stdout)
	if trim == "" {
		return nil
	}

	// Determine basics from args first.
	projectID := projectFromArgs(args) // defined in api.go (same package)
	if projectID == "" {
		projectID = projectFromPositionalArgs(args)
	}

	kind := kindFromArgs(args)
	resType := resourceTypeFromArgs(args)

	var v any
	if err := json.Unmarshal([]byte(trim), &v); err != nil {
		// Not JSON (or malformed). Skip.
		return nil
	}

	now := time.Now()

	// IAM policy: explode bindings -> role+member rows (super useful)
	if isGetIamPolicy(args) {
		return explodeIamPolicy(projectID, kind, resType, v, now)
	}

	// Common case: array output (list commands)
	if arr, ok := v.([]any); ok {
		return explodeArray(args, projectID, kind, resType, arr, now)
	}

	// Some commands return object with items array (safe)
	if obj, ok := v.(map[string]any); ok {
		if itemsAny, ok := obj["items"]; ok {
			if arr, ok := itemsAny.([]any); ok {
				return explodeArray(args, projectID, kind, resType, arr, now)
			}
		}

		// Single object: store as one inventory row
		pid := projectID
		if pid == "" {
			pid = guessProject(obj)
		}

		name := guessName(obj)
		loc := bestLocation(args, obj)

		raw := store.MustCompactJSON(trim)
		it := store.InventoryItem{
			Kind:         kind,
			ProjectID:    emptyOr(pid, "unknown"),
			ResourceType: resType,
			ResourceName: emptyOr(name, "unknown"),
			Location:     emptyOr(loc, "unknown"),
			FetchedAt:    now,
			Source:       "live",
			RawJSON:      raw,
		}
		it.StableID = stableInventoryID(it)
		return []store.InventoryItem{it}
	}

	return nil
}

func explodeArray(args []string, projectID, kind, resType string, arr []any, now time.Time) []store.InventoryItem {
	out := make([]store.InventoryItem, 0, len(arr))

	for _, el := range arr {
		obj, ok := el.(map[string]any)
		if !ok {
			// If it isn't an object, store it anyway.
			b, _ := json.Marshal(el)
			it := store.InventoryItem{
				Kind:         kind,
				ProjectID:    emptyOr(projectID, "unknown"),
				ResourceType: resType,
				ResourceName: "value",
				Location:     "unknown",
				FetchedAt:    now,
				Source:       "live",
				RawJSON:      store.MustCompactJSON(string(b)),
			}
			it.StableID = stableInventoryID(it)
			out = append(out, it)
			continue
		}

		pid := projectID
		if pid == "" {
			pid = guessProject(obj)
		}

		name := guessName(obj)
		loc := bestLocation(args, obj)

		b, _ := json.Marshal(obj)

		it := store.InventoryItem{
			Kind:         kind,
			ProjectID:    emptyOr(pid, "unknown"),
			ResourceType: resType,
			ResourceName: emptyOr(name, "unknown"),
			Location:     emptyOr(loc, "unknown"),
			FetchedAt:    now,
			Source:       "live",
			RawJSON:      store.MustCompactJSON(string(b)),
		}
		it.StableID = stableInventoryID(it)
		out = append(out, it)
	}

	return out
}

func explodeIamPolicy(projectID, kind, resType string, v any, now time.Time) []store.InventoryItem {
	obj, ok := v.(map[string]any)
	if !ok {
		return nil
	}

	pid := projectID
	if pid == "" {
		pid = guessProject(obj)
	}

	bindingsAny, ok := obj["bindings"]
	if !ok {
		// policy with no bindings
		b, _ := json.Marshal(obj)
		it := store.InventoryItem{
			Kind:         kind,
			ProjectID:    emptyOr(pid, "unknown"),
			ResourceType: resType,
			ResourceName: "iam-policy",
			Location:     "global",
			FetchedAt:    now,
			Source:       "live",
			RawJSON:      store.MustCompactJSON(string(b)),
		}
		it.StableID = stableInventoryID(it)
		return []store.InventoryItem{it}
	}

	bindings, ok := bindingsAny.([]any)
	if !ok {
		return nil
	}

	out := make([]store.InventoryItem, 0, len(bindings)*4)

	// One row per (role, member).
	for _, be := range bindings {
		bobj, ok := be.(map[string]any)
		if !ok {
			continue
		}
		role, _ := bobj["role"].(string)

		membersAny, _ := bobj["members"]
		members, _ := membersAny.([]any)

		// If no members array, store binding as a single item.
		if len(members) == 0 {
			b, _ := json.Marshal(bobj)
			it := store.InventoryItem{
				Kind:         kind + " binding",
				ProjectID:    emptyOr(pid, "unknown"),
				ResourceType: resType,
				ResourceName: emptyOr(role, "unknown-role"),
				Location:     "global",
				FetchedAt:    now,
				Source:       "live",
				RawJSON:      store.MustCompactJSON(string(b)),
				PlainEnglish: "IAM binding (role granted).",
			}
			it.StableID = stableInventoryID(it)
			out = append(out, it)
			continue
		}

		for _, me := range members {
			ms, _ := me.(string)
			row := map[string]any{
				"project_id": pid,
				"role":       role,
				"member":     ms,
			}
			b, _ := json.Marshal(row)

			it := store.InventoryItem{
				Kind:         kind + " member",
				ProjectID:    emptyOr(pid, "unknown"),
				ResourceType: resType,
				ResourceName: emptyOr(role, "unknown-role") + " :: " + emptyOr(ms, "unknown-member"),
				Location:     "global",
				FetchedAt:    now,
				Source:       "live",
				RawJSON:      store.MustCompactJSON(string(b)),
				PlainEnglish: "IAM binding member (role granted to a principal).",
			}
			it.StableID = stableInventoryID(it)
			out = append(out, it)
		}
	}

	return out
}

func isGetIamPolicy(args []string) bool {
	// Example: gcloud projects get-iam-policy <project>
	words := nonFlagWords(args)
	if len(words) < 2 {
		return false
	}
	return words[0] == "projects" && words[1] == "get-iam-policy"
}

func projectFromPositionalArgs(args []string) string {
	// gcloud projects get-iam-policy <PROJECT_ID>
	words := nonFlagWords(args)
	if len(words) >= 3 && words[0] == "projects" && words[1] == "get-iam-policy" {
		if strings.TrimSpace(words[2]) != "" {
			return words[2]
		}
	}
	return ""
}

func kindFromArgs(args []string) string {
	words := nonFlagWords(args)
	if len(words) == 0 {
		return "gcloud"
	}
	// readable but stable: first 3 tokens
	max := 3
	if len(words) < max {
		max = len(words)
	}
	return strings.Join(words[:max], " ")
}

func resourceTypeFromArgs(args []string) string {
	words := nonFlagWords(args)
	if len(words) == 0 {
		return "gcloud"
	}
	// generally "compute instances", "storage buckets", "sql instances", "projects get-iam-policy"
	max := 2
	if len(words) < max {
		max = len(words)
	}
	return strings.Join(words[:max], " ")
}

func bestLocation(args []string, obj map[string]any) string {
	// Prefer flags if present
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--zone" && i+1 < len(args) {
			return normalizeLoc(args[i+1])
		}
		if strings.HasPrefix(a, "--zone=") {
			return normalizeLoc(strings.TrimPrefix(a, "--zone="))
		}
		if a == "--region" && i+1 < len(args) {
			return normalizeLoc(args[i+1])
		}
		if strings.HasPrefix(a, "--region=") {
			return normalizeLoc(strings.TrimPrefix(a, "--region="))
		}
		if a == "--location" && i+1 < len(args) {
			return normalizeLoc(args[i+1])
		}
		if strings.HasPrefix(a, "--location=") {
			return normalizeLoc(strings.TrimPrefix(a, "--location="))
		}
	}
	return guessLocation(obj)
}

func nonFlagWords(args []string) []string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		if a == "" {
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		out = append(out, a)
	}
	return out
}

func guessName(obj map[string]any) string {
	for _, k := range []string{"name", "id", "email", "serviceAccountEmail", "selfLink"} {
		if v, ok := obj[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				if k == "selfLink" {
					return lastPathSeg(s)
				}
				return s
			}
		}
	}
	return ""
}

func guessProject(obj map[string]any) string {
	// explicit-ish fields
	for _, k := range []string{"project", "projectId", "project_id", "projectID"} {
		if v, ok := obj[k]; ok {
			if ss, ok := v.(string); ok && strings.TrimSpace(ss) != "" {
				if strings.HasPrefix(ss, "projects/") {
					return strings.TrimPrefix(ss, "projects/")
				}
				if strings.Contains(ss, "/projects/") {
					if p := extractBetween(ss, "/projects/", "/"); p != "" {
						return p
					}
					if p := extractAfter(ss, "/projects/"); p != "" {
						return p
					}
				}
				return ss
			}
		}
	}

	// selfLink is common
	if sl, ok := obj["selfLink"].(string); ok && strings.TrimSpace(sl) != "" {
		if strings.Contains(sl, "/projects/") {
			if p := extractBetween(sl, "/projects/", "/"); p != "" {
				return p
			}
			if p := extractAfter(sl, "/projects/"); p != "" {
				return p
			}
		}
	}

	// scan other string fields for compute URLs
	for _, v := range obj {
		ss, ok := v.(string)
		if !ok {
			continue
		}
		if strings.Contains(ss, "/projects/") {
			if p := extractBetween(ss, "/projects/", "/"); p != "" {
				return p
			}
			if p := extractAfter(ss, "/projects/"); p != "" {
				return p
			}
		}
	}

	return ""
}

func guessLocation(obj map[string]any) string {
	for _, k := range []string{"location", "region", "zone", "gceZone", "zoneUri", "regionUri"} {
		if v, ok := obj[k]; ok {
			if ss, ok := v.(string); ok && strings.TrimSpace(ss) != "" {
				return normalizeLoc(ss)
			}
		}
	}

	// array of locations sometimes
	if v, ok := obj["locations"]; ok {
		if arr, ok := v.([]any); ok && len(arr) > 0 {
			if ss, ok := arr[0].(string); ok && strings.TrimSpace(ss) != "" {
				return normalizeLoc(ss)
			}
		}
	}

	// selfLink parsing
	if sl, ok := obj["selfLink"].(string); ok && strings.TrimSpace(sl) != "" {
		return normalizeLoc(sl)
	}

	return "global"
}

func normalizeLoc(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "unknown"
	}

	// Compute-style URLs
	if strings.Contains(s, "/zones/") {
		if z := extractBetween(s, "/zones/", "/"); z != "" {
			return z
		}
		if z := extractAfter(s, "/zones/"); z != "" {
			return z
		}
	}
	if strings.Contains(s, "/regions/") {
		if r := extractBetween(s, "/regions/", "/"); r != "" {
			return r
		}
		if r := extractAfter(s, "/regions/"); r != "" {
			return r
		}
	}
	if strings.Contains(s, "/locations/") {
		if l := extractBetween(s, "/locations/", "/"); l != "" {
			return l
		}
		if l := extractAfter(s, "/locations/"); l != "" {
			return l
		}
	}

	if strings.EqualFold(s, "global") {
		return "global"
	}

	// If it's a URL we don't understand, take last path seg
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		return lastPathSeg(s)
	}

	return s
}

func lastPathSeg(s string) string {
	s = strings.TrimRight(s, "/")
	if i := strings.LastIndex(s, "/"); i >= 0 && i+1 < len(s) {
		return s[i+1:]
	}
	return s
}

func extractBetween(s, start, end string) string {
	i := strings.Index(s, start)
	if i < 0 {
		return ""
	}
	rest := s[i+len(start):]
	j := strings.Index(rest, end)
	if j < 0 {
		return rest
	}
	return rest[:j]
}

func extractAfter(s, start string) string {
	i := strings.Index(s, start)
	if i < 0 {
		return ""
	}
	rest := s[i+len(start):]
	rest = strings.Trim(rest, "/")
	if j := strings.Index(rest, "/"); j >= 0 {
		return rest[:j]
	}
	return rest
}

func emptyOr(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

// stableInventoryID mirrors store.stableInvID logic without importing it.
// Used to keep inventory rows updating in place across refreshes.
func stableInventoryID(it store.InventoryItem) string {
	return it.Kind + "|" + it.ProjectID + "|" + it.ResourceType + "|" + it.ResourceName + "|" + it.Location
}
