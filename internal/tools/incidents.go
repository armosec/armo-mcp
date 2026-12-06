package tools

import (
	"context"
	"fmt"
	"time"

	"github.com/armosec/armo-mcp/internal/armo"
	"github.com/armosec/armo-mcp/internal/contract"
	"github.com/armosec/armo-mcp/internal/shape"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// status is the triage state a user sees (Open, Investigating, Dismissed, Resolved).
// attributes.incidentStatus is the internal processing state ("completed") and is not shown.
// kind and signature are left out: on live data they hold only empty values.
// creationTimestamp is the time the window filters on. incidentCategory is left
// out, and not offered as a filter: it is empty on every incident of the dev
// account (about 39,000 in 30 days, measured 2026-12-06).
var incidentsSummaryFields = []string{"guid", "name", "descriptiveName", "incidentSeverity", "status", "clusterName", "workloadNamespace", "workloadName", "workloadKind", "creationTimestamp", "updatedTime"}

type QueryIncidentsInput struct {
	AccountInput
	Severity  string   `json:"severity,omitempty" jsonschema:"filter by severity: Critical, High, Medium or Low, in any letter case; a comma-separated list matches any of them"`
	Status    string   `json:"status,omitempty" jsonschema:"filter by triage status: Open, Investigating, Dismissed or Resolved, in any letter case; a comma-separated list matches any of them"`
	Cluster   string   `json:"cluster,omitempty" jsonschema:"filter by cluster name, exactly as ARMO shows it (letter case matters here); a comma-separated list matches any of them"`
	Namespace string   `json:"namespace,omitempty" jsonschema:"filter by workload namespace, exactly as ARMO shows it (letter case matters here); a comma-separated list matches any of them"`
	Last      string   `json:"last,omitempty" jsonschema:"incidents created in the last period: a number and h, d or w, for example 24h, 7d or 30d (at most 366d); default 7d"`
	Since     string   `json:"since,omitempty" jsonschema:"incidents created at or after this date (2026-12-01) or RFC 3339 time; not with last"`
	Until     string   `json:"until,omitempty" jsonschema:"incidents created at or before this date (the whole day) or RFC 3339 time; not with last"`
	Page      int      `json:"page,omitempty" jsonschema:"1-based page (default 1)"`
	PageSize  int      `json:"page_size,omitempty" jsonschema:"items per page (default 25, max 100)"`
	Fields    []string `json:"fields,omitempty" jsonschema:"dotted field paths to return; omit for the summary"`
	Full      bool     `json:"full,omitempty" jsonschema:"return full records (large)"`
}

func (s *Server) queryIncidents(ctx context.Context, ident armo.Identity, in QueryIncidentsInput) (QueryResult, error) {
	pageNum, pageSize := shape.ClampPage(in.Page, in.PageSize, s.Cfg.DefaultPageSize, s.Cfg.MaxPageSize)
	// The window goes in the body's since/until, which the backend applies to
	// creationTimestamp. It always applies: an account can hold tens of thousands
	// of incidents, and reading all of them is slow (11.9 s cold on dev).
	win, err := parseWindow(in.Last, in.Since, in.Until, s.now(), defaultIncidentWindow)
	if err != nil {
		return QueryResult{}, err
	}
	req := armo.ListRequest{Path: "/runtime/incidents", PageNum: pageNum, PageSize: pageSize,
		Extra: map[string]any{"since": win.From.Format(time.RFC3339Nano), "until": win.To.Format(time.RFC3339Nano), "orderBy": incidentsOrder}}

	// Verified against live cadashboardbe (2026-07-21): /runtime/incidents filters by the
	// "incidentSeverity" field via innerFilters with capitalized values (Critical/High/Medium/Low).
	// A flat "severity" key is silently ignored.
	f := map[string]any{}
	for _, e := range []struct {
		enum  contract.Enum
		in    string
		field string
	}{
		{contract.IncidentSeverity, in.Severity, "incidentSeverity"},
		{contract.IncidentStatus, in.Status, "status"},
	} {
		v, err := e.enum.Normalize(e.in)
		if err != nil {
			return QueryResult{}, err
		}
		if v != "" {
			f[e.field] = v
		}
	}
	// Incidents live in MongoDB, where the backend's ignorecase flag does nothing on an
	// exact match, so names are sent as given.
	for _, e := range []struct{ param, in, field string }{
		{"cluster", in.Cluster, "clusterName"},
		{"namespace", in.Namespace, "workloadNamespace"},
	} {
		v, err := contract.ExactName(e.param, e.in)
		if err != nil {
			return QueryResult{}, err
		}
		if v != "" {
			f[e.field] = v
		}
	}
	if len(f) > 0 {
		req.InnerFilters = []map[string]any{f}
	}
	resp, err := s.Client.List(ctx, ident, req)
	if err != nil {
		return QueryResult{}, err
	}
	out, err := s.page(ctx, ident, req, resp, nil, len(f) > 0, in.Fields, in.Full, incidentsSummaryFields)
	if err != nil {
		return QueryResult{}, err
	}
	if win.Default {
		out.Note = joinNotes(fmt.Sprintf("only incidents created in the last 7 days (since %s) are included by default; pass last (for example 30d) or since/until for another period",
			win.From.Format(time.RFC3339)), out.Note)
	}
	return out, nil
}

// incidentsOrder lists the newest incidents first. The backend applies
// creationTimestamp:desc on its own only when pageSize is more than 1; sending it
// keeps the order the same for every page size, and guid keeps paging stable.
const incidentsOrder = "creationTimestamp:desc,guid:asc"

// joinNotes joins the non-empty notes into one sentence list.
func joinNotes(notes ...string) string {
	out := ""
	for _, n := range notes {
		if n == "" {
			continue
		}
		if out != "" {
			out += ". "
		}
		out += n
	}
	return out
}

func (s *Server) QueryIncidents(ctx context.Context, req *mcp.CallToolRequest, in QueryIncidentsInput) (*mcp.CallToolResult, QueryResult, error) {
	return s.call(ctx, req, "query_incidents", in, func(ctx context.Context, ident armo.Identity) (QueryResult, error) {
		return s.queryIncidents(ctx, ident, in)
	})
}
