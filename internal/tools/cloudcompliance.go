package tools

import (
	"context"

	"github.com/armosec/armo-mcp/internal/armo"
	"github.com/armosec/armo-mcp/internal/shape"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Field names verified against live cadashboardbe /cloudposture/frameworks (2026-07-22).
var cloudComplianceSummaryFields = []string{"name", "complianceScorev1", "failedControls", "totalControls", "typeTags"}

type QueryCloudComplianceInput struct {
	AccountInput
	Framework string   `json:"framework,omitempty" jsonschema:"framework name, for example cis_2.0 or soc2"`
	Page      int      `json:"page,omitempty" jsonschema:"1-based page (default 1)"`
	PageSize  int      `json:"page_size,omitempty" jsonschema:"items per page (default 25, max 100)"`
	Fields    []string `json:"fields,omitempty" jsonschema:"dotted field paths to return; omit for the summary"`
	Full      bool     `json:"full,omitempty" jsonschema:"return full records (large)"`
}

func (s *Server) queryCloudCompliance(ctx context.Context, ident armo.Identity, in QueryCloudComplianceInput) (QueryResult, error) {
	pageNum, pageSize := shape.ClampPage(in.Page, in.PageSize, s.Cfg.DefaultPageSize, s.Cfg.MaxPageSize)
	// The backend answers 500 to any orderBy here, so this tool has no sort. The
	// framework filter is frameworkName: the row field "name" is a 500 as a filter.
	req := armo.ListRequest{Path: "/cloudposture/frameworks", PageNum: pageNum, PageSize: pageSize}
	f := map[string]any{}
	if err := nameFilters(f, map[string][2]string{"framework": {"frameworkName", in.Framework}}); err != nil {
		return QueryResult{}, err
	}
	if len(f) > 0 {
		req.InnerFilters = []map[string]any{f}
	}
	resp, err := s.Client.List(ctx, ident, req)
	if err != nil {
		return QueryResult{}, err
	}
	return s.page(ctx, ident, req, resp, nil, len(f) > 0, in.Fields, in.Full, cloudComplianceSummaryFields,
		nameCheck{Param: "framework", Value: in.Framework, Hint: "framework takes a cloud framework name as query_cloud_compliance lists it without filters, for example cis_2.0, soc2 or pci_4.0"})
}

func (s *Server) QueryCloudCompliance(ctx context.Context, req *mcp.CallToolRequest, in QueryCloudComplianceInput) (*mcp.CallToolResult, QueryResult, error) {
	return s.call(ctx, req, "query_cloud_compliance", in, func(ctx context.Context, ident armo.Identity) (QueryResult, error) {
		return s.queryCloudCompliance(ctx, ident, in)
	})
}
