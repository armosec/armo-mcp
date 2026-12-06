package tools

import (
	"context"

	"github.com/armosec/armo-mcp/internal/armo"
	"github.com/armosec/armo-mcp/internal/contract"
	"github.com/armosec/armo-mcp/internal/shape"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The backend returns one row per CVE and package, so the package is part of
// the summary: without it two rows of one CVE look the same. fixVersions is the
// package versions that fix the CVE (empty when none is known), and
// cisaKevInfo.dateAdded is set only for CVEs in CISA's Known Exploited
// Vulnerabilities catalog.
var vulnSummaryFields = []string{"name", "id", "severity", "severityScore", "exploitable", "isRelevant", "epssInfo.epss", "workloadsCount", "componentInfo.name", "componentInfo.version", "componentInfo.fixVersions", "cisaKevInfo.dateAdded"}

type QueryVulnInput struct {
	AccountInput
	Severity string `json:"severity,omitempty" jsonschema:"severity: Critical, High, Medium, Low, Negligible or Unknown"`
	// Workload scope: with cluster/namespace/workload/kind set, the result is the CVEs of those workloads.
	// Combine with list_inventory to build a workload x CVE list one workload at a time.
	Cluster     string   `json:"cluster,omitempty" jsonschema:"only CVEs found in this cluster (name in any letter case)"`
	Namespace   string   `json:"namespace,omitempty" jsonschema:"only CVEs found in workloads of this namespace"`
	Workload    string   `json:"workload,omitempty" jsonschema:"only CVEs found in the workload with this name"`
	Kind        string   `json:"kind,omitempty" jsonschema:"only CVEs found in workloads of this kind, for example deployment, in any letter case"`
	CVE         string   `json:"cve,omitempty" jsonschema:"only this CVE, for example CVE-2024-1234, in any letter case"`
	InUse       *bool    `json:"in_use,omitempty" jsonschema:"true: only CVEs whose package is loaded at runtime in some workload of the account; false: only the rest. Account-wide, not per-workload: with a workload filter set, a CVE still counts as in use when another workload loads the same package version"`
	Exploitable *bool    `json:"exploitable,omitempty" jsonschema:"true: only CVEs that are known exploited (CISA KEV) or highly likely to be (EPSS 0.10 or more); false: only the rest"`
	Sort        string   `json:"sort,omitempty" jsonschema:"severity (worst first, then EPSS; default), epss or name"`
	Page        int      `json:"page,omitempty" jsonschema:"1-based page (default 1)"`
	PageSize    int      `json:"page_size,omitempty" jsonschema:"items per page (default 25, max 100)"`
	Fields      []string `json:"fields,omitempty" jsonschema:"dotted field paths to return; omit for the summary"`
	Full        bool     `json:"full,omitempty" jsonschema:"return full records (large)"`
}

func (s *Server) queryVulnerabilities(ctx context.Context, ident armo.Identity, in QueryVulnInput) (QueryResult, error) {
	pageNum, pageSize := shape.ClampPage(in.Page, in.PageSize, s.Cfg.DefaultPageSize, s.Cfg.MaxPageSize)

	order, err := vulnSort.orderBy(in.Sort)
	if err != nil {
		return QueryResult{}, err
	}
	req := armo.ListRequest{Path: "/vulnerability_v2/vulnerability/list", PageNum: pageNum, PageSize: pageSize, Extra: map[string]any{"orderBy": order}}
	f, err := vulnFilter(in)
	if err != nil {
		return QueryResult{}, err
	}
	if len(f) > 0 {
		req.InnerFilters = []map[string]any{f}
	}
	resp, err := s.Client.List(ctx, ident, req)
	if err != nil {
		return QueryResult{}, err
	}
	out, err := s.page(ctx, ident, req, resp, nil, len(req.InnerFilters) > 0, in.Fields, in.Full, vulnSummaryFields, vulnNameChecks(in.Cluster, in.Namespace, in.Kind)...)
	return s.linked(out, err, resp.Items, ident.CustomerGUID, s.vulnLink)
}

// vulnFilter builds one innerFilters entry; the backend ANDs the keys of an entry.
// The backend matches every value exactly and case-sensitively, so enum values and
// names go through internal/contract; an unknown severity is an error, not an empty result.
// isRelevant takes Yes/No. exploitable takes the UI's labels: a comma means OR, and
// any other value (including Yes) matches everything.
func vulnFilter(in QueryVulnInput) (map[string]any, error) {
	severity, err := contract.VulnSeverity.Normalize(in.Severity)
	if err != nil {
		return nil, err
	}
	f := map[string]any{}
	for k, v := range map[string]string{
		"severity": severity,
		"kind":     contract.VulnWorkloadKind(in.Kind),
		"name":     contract.VulnName(in.CVE),
	} {
		if v != "" {
			f[k] = v
		}
	}
	if err := nameFilters(f, map[string][2]string{
		"cluster": {"cluster", in.Cluster}, "namespace": {"namespace", in.Namespace}, "workload": {"workload", in.Workload},
	}); err != nil {
		return nil, err
	}
	if in.InUse != nil {
		f["isRelevant"] = yesNo(*in.InUse)
	}
	if in.Exploitable != nil {
		f["exploitable"] = exploitableFilter(*in.Exploitable)
	}
	return f, nil
}

func exploitableFilter(b bool) string {
	if b {
		return "Known Exploited,High Likelihood"
	}
	return "No"
}

func yesNo(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}

func (s *Server) QueryVulnerabilities(ctx context.Context, req *mcp.CallToolRequest, in QueryVulnInput) (*mcp.CallToolResult, QueryResult, error) {
	return s.call(ctx, req, "query_vulnerabilities", in, func(ctx context.Context, ident armo.Identity) (QueryResult, error) {
		return s.queryVulnerabilities(ctx, ident, in)
	})
}

// effectiveFields mirrors armoctl precedence: explicit fields win, then full=no projection, else the summary set.
func effectiveFields(fields []string, full bool, summary []string) []string {
	switch {
	case len(fields) > 0:
		return fields
	case full:
		return nil
	default:
		return summary
	}
}
