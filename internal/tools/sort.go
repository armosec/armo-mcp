package tools

import (
	"fmt"
	"strings"
)

// sortKey is one value a tool's sort parameter takes.
type sortKey struct {
	// Name is what the caller passes, for example "critical".
	Name string
	// Fields are the backend fields it orders by, in order. A later field breaks
	// ties of an earlier one (severity, then EPSS).
	Fields []string
	// Desc is the direction used when the caller gives none.
	Desc bool
}

// sortSpec is the sort parameter of one tool: its keys, the default, and a
// tie-breaker that makes pages stable. The backend applies orderBy only when the
// page size is more than 1, and checks each field: an unknown field is a 500 on
// some endpoints and silently ignored on others, so only fields measured on dev
// are listed (docs/features/filter-values.md).
type sortSpec struct {
	Keys []sortKey
	// Default is the key used when the caller gives no sort.
	Default string
	// Tie is the backend field appended ascending to every order, normally an ID.
	Tie string
}

// orderBy returns the backend orderBy for the caller's sort, "<key>" or
// "<key>:asc|desc" in any letter case. Empty input is the default order. An
// unknown key or direction is an error that names the valid keys.
func (s sortSpec) orderBy(in string) (string, error) {
	in = strings.TrimSpace(in)
	name, dir, colon := in, "", false
	if i := strings.LastIndex(in, ":"); i >= 0 {
		name, dir, colon = strings.TrimSpace(in[:i]), strings.ToLower(strings.TrimSpace(in[i+1:])), true
	}
	if in == "" {
		name = s.Default
	}
	k, ok := s.key(name)
	// A colon must be followed by a direction: "severity:" or ":" is a mistake, not the default.
	if !ok || (colon && dir != "asc" && dir != "desc") {
		return "", fmt.Errorf("invalid sort %q: use one of %s, optionally followed by \":asc\" or \":desc\", for example %q",
			in, strings.Join(s.names(), ", "), s.Keys[0].Name+":desc")
	}
	desc := k.Desc
	if dir != "" {
		desc = dir == "desc"
	}
	way := "asc"
	if desc {
		way = "desc"
	}
	parts := make([]string, 0, len(k.Fields)+1)
	for _, f := range k.Fields {
		parts = append(parts, f+":"+way)
	}
	if s.Tie != "" {
		parts = append(parts, s.Tie+":asc")
	}
	return strings.Join(parts, ","), nil
}

func (s sortSpec) key(name string) (sortKey, bool) {
	for _, k := range s.Keys {
		if strings.EqualFold(k.Name, name) {
			return k, true
		}
	}
	return sortKey{}, false
}

func (s sortSpec) names() []string {
	out := make([]string, len(s.Keys))
	for i, k := range s.Keys {
		out[i] = k.Name
	}
	return out
}

// Sort orders of the list tools, measured on dev (2026-12-06). Attack chains,
// cloud compliance and cloud posture have none: the first two answer 500 to any
// orderBy, and a sorted cloud posture read took 12 to 46 s over the raw table.

var vulnSort = sortSpec{
	Keys: []sortKey{
		{Name: "severity", Fields: []string{"severityScore", "epssInfo.epss"}, Desc: true},
		{Name: "epss", Fields: []string{"epssInfo.epss"}, Desc: true},
		{Name: "name", Fields: []string{"name"}},
	},
	Default: "severity",
	Tie:     "id",
}

// The backend orders risk severity by rank (Critical first), not by text.
var riskSort = sortSpec{
	Keys: []sortKey{
		{Name: "severity", Fields: []string{"severity", "affectedResourcesCount"}, Desc: true},
		{Name: "resources", Fields: []string{"affectedResourcesCount"}, Desc: true},
		{Name: "updated", Fields: []string{"lastUpdated"}, Desc: true},
		{Name: "name", Fields: []string{"securityRiskName"}},
	},
	Default: "severity",
	Tie:     "securityRiskID",
}

var imageSort = sortSpec{
	Keys: []sortKey{
		{Name: "critical", Fields: []string{"criticalCount", "highCount"}, Desc: true},
		{Name: "high", Fields: []string{"highCount"}, Desc: true},
		{Name: "workloads", Fields: []string{"workloadsCount"}, Desc: true},
		{Name: "scanned", Fields: []string{"lastScanTime"}, Desc: true},
		{Name: "name", Fields: []string{"repository"}},
	},
	Default: "critical",
	Tie:     "digest",
}

// Inventory has no ID the backend sorts on (resourceHash is a 500), so every key
// ends in cluster, namespace, workload name and kind, which together name a row.
var inventorySort = sortSpec{
	Keys: []sortKey{
		{Name: "cluster", Fields: []string{"cluster", "namespace", "workloadName", "kind"}},
		{Name: "namespace", Fields: []string{"namespace", "workloadName", "cluster", "kind"}},
		{Name: "name", Fields: []string{"workloadName", "cluster", "namespace", "kind"}},
		{Name: "kind", Fields: []string{"kind", "cluster", "namespace", "workloadName"}},
	},
	Default: "cluster",
}

var postureSort = sortSpec{
	Keys: []sortKey{
		{Name: "failed", Fields: []string{"failedResourcesCount"}, Desc: true},
		{Name: "severity", Fields: []string{"baseScore"}, Desc: true},
		{Name: "score", Fields: []string{"complianceScore"}},
		{Name: "name", Fields: []string{"name"}},
	},
	Default: "failed",
	Tie:     "id",
}

// Incidents are stored in MongoDB, which orders text by letters, so severity
// and status are not offered: "High" would sort before "Critical".
var incidentSort = sortSpec{
	Keys: []sortKey{
		{Name: "created", Fields: []string{"creationTimestamp"}, Desc: true},
	},
	Default: "created",
	Tie:     "guid",
}

var cloudAccountSort = sortSpec{
	Keys: []sortKey{
		{Name: "failed", Fields: []string{"failedResources"}, Desc: true},
		{Name: "critical", Fields: []string{"criticalSeverityResources", "highSeverityResources"}, Desc: true},
		{Name: "name", Fields: []string{"accountName"}},
	},
	Default: "failed",
	Tie:     "cloudAccountGUID",
}
