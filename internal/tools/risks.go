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
	Severity string   `json:"severity,omitempty" jsonschema:"filter by severity: Critical, High, Medium or Low, in any letter case; a comma-separated list matches any of them"`
	Page     int      `json:"page,omitempty" jsonschema:"1-based page number (default 1)"`
	PageSize int      `json:"page_size,omitempty" jsonschema:"items per page (default 25, max 100)"`
	Fields   []string `json:"fields,omitempty" jsonschema:"dotted field paths to include; omit for the summary projection"`
	Full     bool     `json:"full,omitempty" jsonschema:"return full records instead of the summary projection"`
}

func (s *Server) queryRisks(ctx context.Context, ident armo.Identity, in QueryRisksInput) (QueryResult, error) {
	pageNum, pageSize := shape.ClampPage(in.Page, in.PageSize, s.Cfg.DefaultPageSize, s.Cfg.MaxPageSize)
	req := armo.ListRequest{Path: "/securityrisks/list", PageNum: pageNum, PageSize: pageSize}
	severity, err := contract.RiskSeverity.Normalize(in.Severity)
	if err != nil {
		return QueryResult{}, err
	}
	if severity != "" {
		req.InnerFilters = []map[string]any{{"severity": severity}}
	}
	resp, err := s.Client.List(ctx, ident, req)
	if err != nil {
		return QueryResult{}, err
	}
	items, note, err := project(resp.Items, in.Fields, in.Full, risksSummaryFields)
	if err != nil {
		return QueryResult{}, err
	}
	return QueryResult{Total: resp.Total, Page: pageNum + 1, PageSize: pageSize, Count: len(items), Items: items, Note: note}, nil
}

func (s *Server) QueryRisks(ctx context.Context, req *mcp.CallToolRequest, in QueryRisksInput) (*mcp.CallToolResult, QueryResult, error) {
	return s.call(ctx, req, "query_risks", in, func(ctx context.Context, ident armo.Identity) (QueryResult, error) {
		return s.queryRisks(ctx, ident, in)
	})
}
