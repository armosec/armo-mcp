package tools

import (
	"context"

	"github.com/armosec/armo-mcp/internal/armo"
	"github.com/armosec/armo-mcp/internal/shape"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Field names verified against live cadashboardbe /posture/controls (2026-07-21):
// controls expose frameworkName (not "framework") and have no "severity"/"scoreFactor";
// scoring is complianceScore/baseScore/score with resource counts.
// latestScan is the filter query_posture always sends.
var latestScan = map[string]any{"isLastScan": "1"}

var postureSummaryFields = []string{"name", "id", "frameworkName", "complianceScore", "baseScore", "status", "section", "affectedResourcesCount", "failedResourcesCount"}

type QueryPostureInput struct {
	AccountInput
	Framework string   `json:"framework,omitempty" jsonschema:"filter controls by compliance framework name, for example NSA, in any letter case"`
	Page      int      `json:"page,omitempty" jsonschema:"1-based page number (default 1)"`
	PageSize  int      `json:"page_size,omitempty" jsonschema:"items per page (default 25, max 100)"`
	Fields    []string `json:"fields,omitempty" jsonschema:"dotted field paths to include; omit for the summary projection"`
	Full      bool     `json:"full,omitempty" jsonschema:"return full records instead of the summary projection"`
}

func (s *Server) queryPosture(ctx context.Context, ident armo.Identity, in QueryPostureInput) (QueryResult, error) {
	pageNum, pageSize := shape.ClampPage(in.Page, in.PageSize, s.Cfg.DefaultPageSize, s.Cfg.MaxPageSize)
	// The backend keeps every past scan (measured on a dev account: about 26 times more rows than the
	// latest scans hold). Without isLastScan the result mixes history into the current posture.
	f := map[string]any{"isLastScan": latestScan["isLastScan"]}
	if err := nameFilters(f, map[string][2]string{"framework": {"frameworkName", in.Framework}}); err != nil {
		return QueryResult{}, err
	}
	req := armo.ListRequest{Path: "/posture/controls", PageNum: pageNum, PageSize: pageSize, InnerFilters: []map[string]any{f}}
	resp, err := s.Client.List(ctx, ident, req)
	if err != nil {
		return QueryResult{}, err
	}
	return s.page(ctx, ident, req, resp, latestScan, in.Framework != "", in.Fields, in.Full, postureSummaryFields,
		nameCheck{Param: "framework", Value: in.Framework, Path: "/uniqueValues/posture/controls", Field: "frameworkName", Base: latestScan})
}

func (s *Server) QueryPosture(ctx context.Context, req *mcp.CallToolRequest, in QueryPostureInput) (*mcp.CallToolResult, QueryResult, error) {
	return s.call(ctx, req, "query_posture", in, func(ctx context.Context, ident armo.Identity) (QueryResult, error) {
		return s.queryPosture(ctx, ident, in)
	})
}
