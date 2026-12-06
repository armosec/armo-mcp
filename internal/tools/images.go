package tools

import (
	"context"

	"github.com/armosec/armo-mcp/internal/armo"
	"github.com/armosec/armo-mcp/internal/shape"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Field names verified against live cadashboardbe /vulnerability_v2/image/list (2026-07-22).
var imagesSummaryFields = []string{"repository", "tag", "registry", "criticalCount", "highCount", "mediumCount", "lowCount", "hasHotCVE", "clustersCount", "workloadsCount", "lastScanTime"}

type QueryImagesInput struct {
	AccountInput
	Registry  string   `json:"registry,omitempty" jsonschema:"registry, for example quay.io"`
	Cluster   string   `json:"cluster,omitempty" jsonschema:"only images running in this cluster"`
	Namespace string   `json:"namespace,omitempty" jsonschema:"only images running in this namespace"`
	Sort      string   `json:"sort,omitempty" jsonschema:"critical (default), high, workloads, scanned or name"`
	Page      int      `json:"page,omitempty" jsonschema:"1-based page (default 1)"`
	PageSize  int      `json:"page_size,omitempty" jsonschema:"items per page (default 25, max 100)"`
	Fields    []string `json:"fields,omitempty" jsonschema:"dotted field paths to return; omit for the summary"`
	Full      bool     `json:"full,omitempty" jsonschema:"return full records (large)"`
}

func (s *Server) queryImages(ctx context.Context, ident armo.Identity, in QueryImagesInput) (QueryResult, error) {
	pageNum, pageSize := shape.ClampPage(in.Page, in.PageSize, s.Cfg.DefaultPageSize, s.Cfg.MaxPageSize)
	order, err := imageSort.orderBy(in.Sort)
	if err != nil {
		return QueryResult{}, err
	}
	req := armo.ListRequest{Path: "/vulnerability_v2/image/list", PageNum: pageNum, PageSize: pageSize, Extra: map[string]any{"orderBy": order}}
	f := map[string]any{}
	if err := nameFilters(f, map[string][2]string{
		"registry": {"registry", in.Registry}, "cluster": {"cluster", in.Cluster}, "namespace": {"namespace", in.Namespace},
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
	return s.page(ctx, ident, req, resp, nil, len(f) > 0, in.Fields, in.Full, imagesSummaryFields, scopeNameChecks(in.Cluster, in.Namespace)...)
}

func (s *Server) QueryImages(ctx context.Context, req *mcp.CallToolRequest, in QueryImagesInput) (*mcp.CallToolResult, QueryResult, error) {
	return s.call(ctx, req, "query_images", in, func(ctx context.Context, ident armo.Identity) (QueryResult, error) {
		return s.queryImages(ctx, ident, in)
	})
}
