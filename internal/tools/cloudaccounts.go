package tools

import (
	"context"

	"github.com/armosec/armo-mcp/internal/armo"
	"github.com/armosec/armo-mcp/internal/contract"
	"github.com/armosec/armo-mcp/internal/shape"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Field names verified against live cadashboardbe /cloudposture/accounts (2026-07-22).
var cloudAccountsSummaryFields = []string{"accountName", "accountID", "cloudAccountGUID", "reportGUID", "provider", "isConnected", "criticalSeverityResources", "highSeverityResources", "mediumSeverityResources", "lowSeverityResources", "failedResources", "frameworks"}

type ListCloudAccountsInput struct {
	AccountInput
	Provider string   `json:"provider,omitempty" jsonschema:"filter by cloud provider: aws, azure or gcp, in any letter case"`
	Sort     string   `json:"sort,omitempty" jsonschema:"failed (default), critical or name"`
	Page     int      `json:"page,omitempty" jsonschema:"1-based page (default 1)"`
	PageSize int      `json:"page_size,omitempty" jsonschema:"items per page (default 25, max 100)"`
	Fields   []string `json:"fields,omitempty" jsonschema:"dotted field paths to return; omit for the summary"`
	Full     bool     `json:"full,omitempty" jsonschema:"return full records (large)"`
}

func (s *Server) listCloudAccounts(ctx context.Context, ident armo.Identity, in ListCloudAccountsInput) (QueryResult, error) {
	pageNum, pageSize := shape.ClampPage(in.Page, in.PageSize, s.Cfg.DefaultPageSize, s.Cfg.MaxPageSize)
	order, err := cloudAccountSort.orderBy(in.Sort)
	if err != nil {
		return QueryResult{}, err
	}
	req := armo.ListRequest{Path: "/cloudposture/accounts", PageNum: pageNum, PageSize: pageSize, Extra: map[string]any{"orderBy": order}}
	provider, err := contract.CloudProvider.Normalize(in.Provider)
	if err != nil {
		return QueryResult{}, err
	}
	if provider != "" {
		req.InnerFilters = []map[string]any{{"provider": provider}}
	}
	resp, err := s.Client.List(ctx, ident, req)
	if err != nil {
		return QueryResult{}, err
	}
	return s.page(ctx, ident, req, resp, nil, len(req.InnerFilters) > 0, in.Fields, in.Full, cloudAccountsSummaryFields)
}

func (s *Server) ListCloudAccounts(ctx context.Context, req *mcp.CallToolRequest, in ListCloudAccountsInput) (*mcp.CallToolResult, QueryResult, error) {
	return s.call(ctx, req, "list_cloud_accounts", in, func(ctx context.Context, ident armo.Identity) (QueryResult, error) {
		return s.listCloudAccounts(ctx, ident, in)
	})
}
