package tools

import (
	"context"

	"github.com/armosec/armo-mcp/internal/armo"
	"github.com/armosec/armo-mcp/internal/contract"
	"github.com/armosec/armo-mcp/internal/shape"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Field names verified against live cadashboardbe /securityrisks/list (2026-07-22):
// risks use securityRiskID/securityRiskName (not id/name); severity filter via innerFilters.
var risksSummaryFields = []string{"securityRiskID", "securityRiskName", "severity", "category", "smartRemediation", "affectedResourcesCount", "affectedClustersCount", "affectedNamespacesCount", "lastUpdated"}

type QueryRisksInput struct {
	AccountInput
	Severity  string   `json:"severity,omitempty" jsonschema:"severity: Critical, High, Medium or Low"`
	Category  string   `json:"category,omitempty" jsonschema:"risk category, for example Workloads or Attack path"`
	Cluster   string   `json:"cluster,omitempty" jsonschema:"only risks in this cluster; counts then cover it only"`
	Namespace string   `json:"namespace,omitempty" jsonschema:"only risks in this namespace; counts then cover it only"`
	Sort      string   `json:"sort,omitempty" jsonschema:"severity (default), resources, updated or name"`
	Page      int      `json:"page,omitempty" jsonschema:"1-based page (default 1)"`
	PageSize  int      `json:"page_size,omitempty" jsonschema:"items per page (default 25, max 100)"`
	Fields    []string `json:"fields,omitempty" jsonschema:"dotted field paths to return; omit for the summary"`
	Full      bool     `json:"full,omitempty" jsonschema:"return full records (large)"`
}

func (s *Server) queryRisks(ctx context.Context, ident armo.Identity, in QueryRisksInput) (QueryResult, error) {
	pageNum, pageSize := shape.ClampPage(in.Page, in.PageSize, s.Cfg.DefaultPageSize, s.Cfg.MaxPageSize)
	order, err := riskSort.orderBy(in.Sort)
	if err != nil {
		return QueryResult{}, err
	}
	req := armo.ListRequest{Path: "/securityrisks/list", PageNum: pageNum, PageSize: pageSize, Extra: map[string]any{"orderBy": order}}
	severity, err := contract.RiskSeverity.Normalize(in.Severity)
	if err != nil {
		return QueryResult{}, err
	}
	f := map[string]any{}
	if severity != "" {
		f["severity"] = severity
	}
	// cluster and namespace scope the risk: a risk is listed when it affects a
	// resource there, and its affected counts cover only those resources.
	if err := nameFilters(f, map[string][2]string{
		"category": {"category", in.Category}, "cluster": {"cluster", in.Cluster}, "namespace": {"namespace", in.Namespace},
	}); err != nil {
		return QueryResult{}, err
	}
	if len(f) > 0 {
		req.InnerFilters = []map[string]any{f}
	}
	resp, err := s.Client.List(ctx, ident, req)
	if err != nil {
		return QueryResult{}, err
	}
	out, err := s.page(ctx, ident, req, resp, nil, len(f) > 0, in.Fields, in.Full, risksSummaryFields, scopeNameChecks(in.Cluster, in.Namespace)...)
	return s.linked(out, err, resp.Items, ident.CustomerGUID, s.riskLink)
}

func (s *Server) QueryRisks(ctx context.Context, req *mcp.CallToolRequest, in QueryRisksInput) (*mcp.CallToolResult, QueryResult, error) {
	return s.call(ctx, req, "query_risks", in, func(ctx context.Context, ident armo.Identity) (QueryResult, error) {
		return s.queryRisks(ctx, ident, in)
	})
}
