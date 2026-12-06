package tools

import (
	"context"

	"github.com/armosec/armo-mcp/internal/armo"
	"github.com/armosec/armo-mcp/internal/contract"
	"github.com/armosec/armo-mcp/internal/shape"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Field names verified against live cadashboardbe /inventory/list (2026-07-22).
var inventorySummaryFields = []string{"workloadName", "namespace", "cluster", "kind", "type", "provider", "region", "status", "riskFactors", "creationTimestamp"}

type ListInventoryInput struct {
	AccountInput
	Kind       string   `json:"kind,omitempty" jsonschema:"kind, for example Deployment or CronJob"`
	Cluster    string   `json:"cluster,omitempty" jsonschema:"cluster name"`
	Namespace  string   `json:"namespace,omitempty" jsonschema:"namespace"`
	Status     string   `json:"status,omitempty" jsonschema:"runtime learning status: completed, partial, learning, missing or unavailable"`
	RiskFactor string   `json:"risk_factor,omitempty" jsonschema:"Internet facing, External facing, Privileged, Secret access, Data access, Host access, AI/LLM client or AI/LLM service"`
	Provider   string   `json:"provider,omitempty" jsonschema:"cloud provider, for example aws"`
	Sort       string   `json:"sort,omitempty" jsonschema:"cluster (default), namespace, name or kind"`
	Page       int      `json:"page,omitempty" jsonschema:"1-based page (default 1)"`
	PageSize   int      `json:"page_size,omitempty" jsonschema:"items per page (default 25, max 100)"`
	Fields     []string `json:"fields,omitempty" jsonschema:"dotted field paths to return; omit for the summary"`
	Full       bool     `json:"full,omitempty" jsonschema:"return full records (large)"`
}

func (s *Server) listInventory(ctx context.Context, ident armo.Identity, in ListInventoryInput) (QueryResult, error) {
	pageNum, pageSize := shape.ClampPage(in.Page, in.PageSize, s.Cfg.DefaultPageSize, s.Cfg.MaxPageSize)
	order, err := inventorySort.orderBy(in.Sort)
	if err != nil {
		return QueryResult{}, err
	}
	req := armo.ListRequest{Path: "/inventory/list", PageNum: pageNum, PageSize: pageSize, Extra: map[string]any{"orderBy": order}}
	f, err := inventoryFilter(in)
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
	out, err := s.page(ctx, ident, req, resp, nil, len(f) > 0, in.Fields, in.Full, inventorySummaryFields, scopeNameChecks(in.Cluster, in.Namespace)...)
	return s.linked(out, err, resp.Items, ident.CustomerGUID, s.workloadLink)
}

// inventoryFilter builds the filter of list_inventory. The backend ignores a
// filter key it does not know (it returns every row), so only keys measured on
// dev are sent. riskFactors is an array, where the ignorecase flag is a backend
// 500, so it goes through an enum that returns the exact text.
func inventoryFilter(in ListInventoryInput) (map[string]any, error) {
	f := map[string]any{}
	if err := nameFilters(f, map[string][2]string{
		"kind": {"kind", in.Kind}, "cluster": {"cluster", in.Cluster}, "namespace": {"namespace", in.Namespace}, "provider": {"provider", in.Provider},
	}); err != nil {
		return nil, err
	}
	for _, e := range []struct {
		enum  contract.Enum
		in    string
		field string
	}{
		{contract.InventoryStatus, in.Status, "status"},
		{contract.RiskFactor, in.RiskFactor, "riskFactors"},
	} {
		v, err := e.enum.Normalize(e.in)
		if err != nil {
			return nil, err
		}
		if v != "" {
			f[e.field] = v
		}
	}
	return f, nil
}

func (s *Server) ListInventory(ctx context.Context, req *mcp.CallToolRequest, in ListInventoryInput) (*mcp.CallToolResult, QueryResult, error) {
	return s.call(ctx, req, "list_inventory", in, func(ctx context.Context, ident armo.Identity) (QueryResult, error) {
		return s.listInventory(ctx, ident, in)
	})
}
