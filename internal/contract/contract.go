// Package contract holds the exact text the ARMO backend matches on.
//
// Every backend list endpoint matches filter values exactly and case-sensitively,
// and the casing differs per endpoint (severity is "Critical" for Kubernetes
// findings and "critical" for cloud posture). A value in the wrong case is not an
// error: the backend answers 200 with zero rows, which an assistant reads as
// "nothing found". Tools therefore never send caller text as is. They pass it
// through this package, which accepts any casing, returns the backend's text,
// and rejects a value the backend does not know with the list of valid ones.
//
// test/contract checks this table against a live backend.
package contract

import (
	"fmt"
	"strings"
)

// Enum is the closed set of values one backend field accepts, in the backend's exact text.
type Enum struct {
	// Name is the tool parameter the values belong to, used in error messages.
	Name   string
	Values []string
}

var (
	// VulnSeverity is the severity of /vulnerability_v2 findings.
	VulnSeverity = Enum{Name: "severity", Values: []string{"Critical", "High", "Medium", "Low", "Negligible", "Unknown"}}
	// IncidentSeverity is incidentSeverity on /runtime/incidents.
	IncidentSeverity = Enum{Name: "severity", Values: []string{"Critical", "High", "Medium", "Low"}}
	// RiskSeverity is severity on /securityrisks/list.
	RiskSeverity = Enum{Name: "severity", Values: []string{"Critical", "High", "Medium", "Low"}}
	// CloudSeverity is severity on /cloudposture/controls. Lower case, unlike the others.
	CloudSeverity = Enum{Name: "severity", Values: []string{"critical", "high", "medium", "low", "info", "none"}}
	// CloudProvider is provider on /cloudposture/accounts.
	CloudProvider = Enum{Name: "provider", Values: []string{"aws", "azure", "gcp"}}
	// PostureStatus is statusText on /posture/controls. Lower case. The ingester stores
	// passed, excluded and irrelevant controls all as "passed" (the reason is in
	// subStatusText), so there is no separate value for them.
	PostureStatus = Enum{Name: "status", Values: []string{"failed", "passed", "skipped", "error"}}
	// IncidentStatus is status on /runtime/incidents: the triage state a user sets.
	IncidentStatus = Enum{Name: "status", Values: []string{"Open", "Investigating", "Dismissed", "Resolved"}}
	// InventoryStatus is status on /inventory/list: how far the runtime sensor got in
	// learning the workload's behavior (its application profile).
	InventoryStatus = Enum{Name: "status", Values: []string{"completed", "partial", "learning", "missing", "unavailable"}}
	// RiskFactor is riskFactors on /inventory/list (armoapi-go armotypes.RiskFactor).
	// The field is an array, where the ignorecase flag is a backend 500, so the
	// exact text matters.
	RiskFactor = Enum{Name: "risk_factor", Values: []string{"Internet facing", "External facing", "Privileged", "Secret access", "Data access", "Host access", "AI/LLM client", "AI/LLM service"}}
)

// Normalize returns in rewritten to the backend's exact text. Matching ignores
// case and surrounding space. A comma separates several values, which the
// backend ORs. Empty input stays empty. A value outside the set, or input made
// only of commas, is an error that names the valid values.
func (e Enum) Normalize(in string) (string, error) {
	if strings.TrimSpace(in) == "" {
		return "", nil
	}
	parts := strings.Split(in, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		v, ok := e.lookup(p)
		if !ok {
			return "", fmt.Errorf("invalid %s %q: valid values are %s", e.Name, p, strings.Join(e.Values, ", "))
		}
		out = append(out, v)
	}
	if len(out) == 0 {
		// Only separators, such as ",": not empty input, and sending no filter would return everything.
		return "", fmt.Errorf("invalid %s %q: valid values are %s", e.Name, strings.TrimSpace(in), strings.Join(e.Values, ", "))
	}
	return strings.Join(out, ","), nil
}

func (e Enum) lookup(in string) (string, bool) {
	for _, v := range e.Values {
		if strings.EqualFold(v, in) {
			return v, true
		}
	}
	return "", false
}

// ignoreCase is the backend's opt-in case-insensitive exact match. It works on
// the Postgres-backed endpoints (vulnerabilities, workloads, posture, cloud
// posture; measured on dev). It does not work on /runtime/incidents.
const ignoreCase = "|equal&ignorecase"

// Name returns a free-text name filter (cluster, namespace, workload, framework)
// that matches whatever letter case the caller used. A comma separates several
// names; the flag goes on each one, because the backend reads it per value.
//
// "|" starts a backend match operator. No name contains one, and an unknown
// operator is a backend 500, so it is rejected here. param names the tool
// parameter in the error.
func Name(param, in string) (string, error) {
	if strings.Contains(in, "|") {
		return "", fmt.Errorf("invalid %s %q: a name must not contain \"|\"", param, in)
	}
	parts := strings.Split(in, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p+ignoreCase)
		}
	}
	return strings.Join(out, ","), nil
}

// ExactName returns a free-text filter for an endpoint where the backend cannot
// match in any letter case (/runtime/incidents is stored in MongoDB, where the
// ignorecase flag is dropped on an exact match). The names are sent as given,
// trimmed; a comma separates several. A "|" is rejected as in Name.
func ExactName(param, in string) (string, error) {
	if strings.Contains(in, "|") {
		return "", fmt.Errorf("invalid %s %q: a name must not contain \"|\"", param, in)
	}
	parts := strings.Split(in, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, ","), nil
}

// VulnWorkloadKind returns a workload kind as /vulnerability_v2 stores it: lower
// case ("deployment"). The set is open (any Kubernetes kind), so it is not an Enum.
func VulnWorkloadKind(in string) string {
	return strings.ToLower(strings.TrimSpace(in))
}

// VulnName returns a vulnerability ID as the backend stores it. CVE IDs are
// upper case ("CVE-2024-1234"). Other IDs, such as GHSA, are mixed case and
// are left as given.
func VulnName(in string) string {
	in = strings.TrimSpace(in)
	if len(in) >= 4 && strings.EqualFold(in[:4], "cve-") {
		return strings.ToUpper(in)
	}
	return in
}
