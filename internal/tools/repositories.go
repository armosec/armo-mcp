package tools

import (
	"context"

	"github.com/armosec/armo-mcp/internal/armo"
	"github.com/armosec/armo-mcp/internal/shape"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Field names verified against live cadashboardbe /repositoryPosture/repositories (2026-07-22).
var repositoriesSummaryFields = []string{"name", "kind", "statusText", "timestamp", "frameworks", "controlsStats", "reportGUID"}

type ListRepositoriesInput struct {
	AccountInput
	Page     int      `json:"page,omitempty" jsonschema:"1-based page number (default 1)"`
	PageSize int      `json:"page_size,omitempty" jsonschema:"items per page (default 25, max 100)"`
	Fields   []string `json:"fields,omitempty" jsonschema:"dotted field paths to include; omit for the summary projection"`
	Full     bool     `json:"full,omitempty" jsonschema:"return full records instead of the summary projection"`
}

func (s *Server) listRepositories(ctx context.Context, ident armo.Identity, in ListRepositoriesInput) (QueryResult, error) {
	pageNum, pageSize := shape.ClampPage(in.Page, in.PageSize, s.Cfg.DefaultPageSize, s.Cfg.MaxPageSize)
	req := armo.ListRequest{Path: "/repositoryPosture/repositories", PageNum: pageNum, PageSize: pageSize}
	resp, err := s.Client.List(ctx, ident, req)
	if err != nil {
		return QueryResult{}, err
	}
	return s.page(ctx, ident, req, resp, nil, len(req.InnerFilters) > 0, in.Fields, in.Full, repositoriesSummaryFields)
}

func (s *Server) ListRepositories(ctx context.Context, req *mcp.CallToolRequest, in ListRepositoriesInput) (*mcp.CallToolResult, QueryResult, error) {
	return s.call(ctx, req, "list_repositories", in, func(ctx context.Context, ident armo.Identity) (QueryResult, error) {
		return s.listRepositories(ctx, ident, in)
	})
}
