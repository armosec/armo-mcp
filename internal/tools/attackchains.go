package tools

import (
	"context"

	"github.com/armosec/armo-mcp/internal/armo"
	"github.com/armosec/armo-mcp/internal/shape"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Field names verified against live cadashboardbe /attackchains (2026-07-22).
// The endpoint nests the array under response.attackChains (see ResponseKey).
// attackChainID identifies a chain. guid is left out: the backend fills it with
// the account's ID, the same on every row.
var attackChainsSummaryFields = []string{"name", "attackChainID", "clusterName", "status", "uiStatus", "description", "creationTime"}

// The backend computes each chain on request: about 0.25 s per row on dev
// (10 rows 2.9 s, 25 rows 6.7 s) and 100 rows pass the 30 s timeout.
const (
	attackChainsDefaultSize = 10
	attackChainsMaxPageSize = 25
)

type QueryAttackChainsInput struct {
	AccountInput
	Page     int      `json:"page,omitempty" jsonschema:"1-based page number (default 1)"`
	PageSize int      `json:"page_size,omitempty" jsonschema:"items per page (default 10, max 25: each chain is slow to compute)"`
	Fields   []string `json:"fields,omitempty" jsonschema:"dotted field paths to include; omit for the summary projection"`
	Full     bool     `json:"full,omitempty" jsonschema:"return full records instead of the summary projection"`
}

func (s *Server) queryAttackChains(ctx context.Context, ident armo.Identity, in QueryAttackChainsInput) (QueryResult, error) {
	pageNum, pageSize := shape.ClampPage(in.Page, in.PageSize, attackChainsDefaultSize, attackChainsMaxPageSize)
	req := armo.ListRequest{Path: "/attackchains", PageNum: pageNum, PageSize: pageSize, ResponseKey: "attackChains"}
	resp, err := s.Client.List(ctx, ident, req)
	if err != nil {
		return QueryResult{}, err
	}
	return s.page(ctx, ident, req, resp, nil, len(req.InnerFilters) > 0, in.Fields, in.Full, attackChainsSummaryFields)
}

func (s *Server) QueryAttackChains(ctx context.Context, req *mcp.CallToolRequest, in QueryAttackChainsInput) (*mcp.CallToolResult, QueryResult, error) {
	return s.call(ctx, req, "query_attack_chains", in, func(ctx context.Context, ident armo.Identity) (QueryResult, error) {
		return s.queryAttackChains(ctx, ident, in)
	})
}
