package tools

import (
	"context"
	"fmt"

	"github.com/armosec/armo-mcp/internal/armo"
)

// page turns one backend list response into a tool result. An empty page gets a
// note saying why it is empty, so "nothing found" is never confused with
// "asked wrongly".
//
// base is the filter the tool always sends (for example the latest posture
// scan). filtered says whether the caller added filters of their own.
func (s *Server) page(ctx context.Context, ident armo.Identity, req armo.ListRequest, resp *armo.ListResponse,
	base map[string]any, filtered bool, fields []string, full bool, summary []string, names ...nameCheck) (QueryResult, error) {
	items, note, err := project(resp.Items, fields, full, summary)
	if err != nil {
		return QueryResult{}, err
	}
	if len(items) == 0 {
		note = s.emptyNote(ctx, ident, req, resp.Total, base, filtered, names...)
	}
	return QueryResult{Total: resp.Total, Page: req.PageNum + 1, PageSize: req.PageSize, Count: len(items), Items: items, Note: note}, nil
}

// emptyNote explains an empty page. req.PageNum is 0-based.
//
// The backend answers a page past the end with no rows and the real total, so
// that case needs no extra call. A filtered query with no match costs one more
// call, for the total without the caller's filters: it tells the assistant
// whether the account has no such data or the filters exclude all of it.
// When data exists, each name the caller filtered on is also checked against
// the names the account has (see unknownNames).
func (s *Server) emptyNote(ctx context.Context, ident armo.Identity, req armo.ListRequest, total int, base map[string]any, filtered bool, names ...nameCheck) string {
	if total > 0 {
		last := (total + req.PageSize - 1) / req.PageSize
		return fmt.Sprintf("page %d is past the end: %d items match and the last page is %d (page_size %d)", req.PageNum+1, total, last, req.PageSize)
	}
	if !filtered {
		return ""
	}
	// Only the total is read, so the order is dropped; the rest of Extra (such as
	// the incident time window) is scope and stays.
	extra := make(map[string]any, len(req.Extra))
	for k, v := range req.Extra {
		if k != "orderBy" {
			extra[k] = v
		}
	}
	all := armo.ListRequest{Path: req.Path, PageSize: 1, Extra: extra, ResponseKey: req.ResponseKey}
	if len(base) > 0 {
		all.InnerFilters = []map[string]any{base}
	}
	resp, err := s.Client.List(ctx, ident, all)
	if err != nil {
		// The hint is best effort: the empty result itself is still correct.
		return "no items match these filters; check each filter value or retry with fewer filters"
	}
	if resp.Total == 0 {
		return "no items match, and there are none without the filters either: this account has no data of this kind"
	}
	note := fmt.Sprintf("no items match these filters, but %d items exist without them. If that is unexpected, check each filter value (a name must be the one ARMO stores) or drop filters one at a time", resp.Total)
	if unknown := s.unknownNames(ctx, ident, names); unknown != "" {
		note += ". " + unknown
	}
	return note
}
