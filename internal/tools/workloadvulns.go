package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/armosec/armo-mcp/internal/armo"
	"github.com/armosec/armo-mcp/internal/contract"
	"github.com/armosec/armo-mcp/internal/shape"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// workloadVulnsMaxPageSize bounds the workloads per call; each one costs a backend request.
	workloadVulnsMaxPageSize = 25
	workloadVulnsDefaultSize = 10
	// workloadVulnsMaxPerWorkload bounds the backend findings read per workload, before the per-CVE dedupe.
	workloadVulnsMaxPerWorkload = 100
	// workloadVulnsConcurrency bounds the parallel backend requests of one call.
	workloadVulnsConcurrency = 4
)

// workloadsCount is left out: it is the account-wide number of workloads with the CVE, misleading on a per-workload row.
var workloadVulnFields = []string{"name", "id", "severity", "exploitable", "isRelevant", "epssInfo.epss"}

type QueryWorkloadVulnInput struct {
	AccountInput
	Cluster     string   `json:"cluster,omitempty" jsonschema:"only workloads of this cluster (name in any letter case)"`
	Namespace   string   `json:"namespace,omitempty" jsonschema:"only workloads of this namespace"`
	Kind        string   `json:"kind,omitempty" jsonschema:"only workloads of this kind, for example deployment"`
	Workload    string   `json:"workload,omitempty" jsonschema:"only the workload with this name"`
	Severity    string   `json:"severity,omitempty" jsonschema:"only CVEs of this severity: Critical, High, Medium, Low, Negligible or Unknown, in any letter case; a comma-separated list matches any of them"`
	CVE         string   `json:"cve,omitempty" jsonschema:"only this CVE, for example CVE-2024-1234"`
	InUse       *bool    `json:"in_use,omitempty" jsonschema:"true: only CVEs whose package is loaded at runtime in some workload of the account; false: only the rest. Account-wide, not per-workload: a workload that never ran with relevancy data still matches when another workload loads the same package version"`
	Exploitable *bool    `json:"exploitable,omitempty" jsonschema:"true: only CVEs that are known exploited (CISA KEV) or highly likely to be (EPSS 0.10 or more); false: only the rest"`
	Page        int      `json:"page,omitempty" jsonschema:"1-based page number over workloads (default 1)"`
	PageSize    int      `json:"page_size,omitempty" jsonschema:"workloads per page (default 10, max 25)"`
	Fields      []string `json:"fields,omitempty" jsonschema:"dotted CVE field paths to include besides the workload columns (name is always included); omit for the summary projection"`
}

// workloadRef is the part of a /vulnerability_v2/workload/list item that names a workload.
type workloadRef struct {
	Cluster   string `json:"cluster"`
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
}

// queryWorkloadVulnerabilities pages over workloads and returns one row per workload and CVE.
// Total counts workloads, not rows; Count is the rows on this page.
func (s *Server) queryWorkloadVulnerabilities(ctx context.Context, ident armo.Identity, in QueryWorkloadVulnInput) (QueryResult, error) {
	pageNum, pageSize := shape.ClampPage(in.Page, in.PageSize, workloadVulnsDefaultSize, workloadVulnsMaxPageSize)

	// Check the severity once, before any backend call: every per-workload request reuses it.
	if _, err := contract.VulnSeverity.Normalize(in.Severity); err != nil {
		return QueryResult{}, err
	}

	// The backend's default order is unstable across pages (workloads repeat or go missing), so sort on the unique key.
	wlReq := armo.ListRequest{Path: "/vulnerability_v2/workload/list", PageNum: pageNum, PageSize: pageSize, Extra: map[string]any{"orderBy": "resourceHash:asc"}}
	f, err := workloadFilter(in)
	if err != nil {
		return QueryResult{}, err
	}
	if len(f) > 0 {
		wlReq.InnerFilters = []map[string]any{f}
	}
	wlResp, err := s.Client.List(ctx, ident, wlReq)
	if err != nil {
		return QueryResult{}, err
	}
	workloads := make([]workloadRef, 0, len(wlResp.Items))
	for _, raw := range wlResp.Items {
		var w workloadRef
		if err := json.Unmarshal(raw, &w); err != nil {
			return QueryResult{}, err
		}
		workloads = append(workloads, w)
	}

	fields := workloadVulnFields
	if len(in.Fields) > 0 {
		// Always keep the CVE name: it identifies the row and drives the per-workload dedupe.
		fields = append([]string{"name"}, in.Fields...)
	}
	perWorkload := make([][]map[string]any, len(workloads))
	truncated := make([]bool, len(workloads))
	checks := make([]fieldCheck, len(workloads))
	errs := make([]error, len(workloads))
	sem := make(chan struct{}, workloadVulnsConcurrency)
	var wg sync.WaitGroup
	for i, w := range workloads {
		wg.Add(1)
		go func(i int, w workloadRef) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			perWorkload[i], truncated[i], checks[i], errs[i] = s.workloadCVEs(ctx, ident, in, w, fields)
		}(i, w)
	}
	wg.Wait()
	for _, e := range errs {
		if e != nil {
			return QueryResult{}, e
		}
	}
	fieldNote, err := missingFields(in.Fields, checks)
	if err != nil {
		return QueryResult{}, err
	}

	items := []map[string]any{}
	empty, cut := 0, 0
	for i, rows := range perWorkload {
		if len(rows) == 0 {
			empty++
		}
		if truncated[i] {
			cut++
		}
		items = append(items, rows...)
	}
	res := QueryResult{Total: wlResp.Total, Page: pageNum + 1, PageSize: pageSize, Count: len(items), Items: items}
	res.Note = workloadVulnNote(len(workloads), empty, cut)
	if len(workloads) == 0 {
		// No workload on the page: say whether the page is past the end or the workload filters match nothing.
		if n := s.emptyNote(ctx, ident, wlReq, wlResp.Total, nil, len(wlReq.InnerFilters) > 0); n != "" {
			res.Note = n
		}
	}
	if fieldNote != "" {
		res.Note += "; " + fieldNote
	}
	return res, nil
}

// fieldCheck is what one workload's findings say about the caller's fields.
type fieldCheck struct {
	// checked is false when the workload had no findings, which says nothing about field names.
	checked   bool
	unknown   []string
	available []string
}

// missingFields applies the rule of project across the fan-out: a requested
// field counts as missing only when no finding of any workload on the page has
// it. All missing is an error, some missing is a note.
func missingFields(requested []string, checks []fieldCheck) (string, error) {
	if len(requested) == 0 {
		return "", nil
	}
	missing := map[string]bool{}
	for _, f := range requested {
		missing[f] = true
	}
	var available []string
	any := false
	for _, c := range checks {
		if !c.checked {
			continue
		}
		any = true
		if available == nil {
			available = c.available
		}
		absent := map[string]bool{}
		for _, f := range c.unknown {
			absent[f] = true
		}
		for f := range missing {
			if !absent[f] {
				delete(missing, f)
			}
		}
	}
	if !any || len(missing) == 0 {
		return "", nil
	}
	var names []string
	for _, f := range requested {
		if missing[f] {
			names = append(names, f)
		}
	}
	msg := fmt.Sprintf("fields not present on any returned record: %s; top-level fields these records have: %s (use dotted paths for nested fields)",
		strings.Join(names, ", "), strings.Join(available, ", "))
	if len(names) == len(requested) {
		return "", fmt.Errorf("%s", msg)
	}
	return msg, nil
}

// workloadCVEs returns the matching CVEs of one workload, one row per CVE, and whether more existed than were kept.
func (s *Server) workloadCVEs(ctx context.Context, ident armo.Identity, in QueryWorkloadVulnInput, w workloadRef, fields []string) ([]map[string]any, bool, fieldCheck, error) {
	var check fieldCheck
	f, err := vulnFilter(QueryVulnInput{
		Kind: w.Kind, Severity: in.Severity, CVE: in.CVE, InUse: in.InUse, Exploitable: in.Exploitable,
	})
	if err != nil {
		return nil, false, check, err
	}
	// These names come from the backend's own row, so they are matched exactly:
	// two workloads whose names differ only in letter case stay apart.
	f["cluster"], f["namespace"], f["workload"] = w.Cluster, w.Namespace, w.Name
	resp, err := s.Client.List(ctx, ident, armo.ListRequest{
		Path: "/vulnerability_v2/vulnerability/list", PageNum: 0, PageSize: workloadVulnsMaxPerWorkload,
		InnerFilters: []map[string]any{f},
	})
	if err != nil {
		return nil, false, check, fmt.Errorf("workload %s/%s: %w", w.Namespace, w.Name, err)
	}
	if len(in.Fields) > 0 && len(resp.Items) > 0 {
		check.checked = true
		if check.unknown, check.available, err = shape.Unknown(resp.Items, in.Fields); err != nil {
			return nil, false, check, err
		}
	}
	items, err := shape.Project(resp.Items, fields)
	if err != nil {
		return nil, false, check, err
	}
	rows := make([]map[string]any, 0, len(items))
	seen := map[any]bool{}
	for _, it := range items {
		// The same CVE in several packages of one workload is one row.
		if name, ok := it["name"]; ok {
			if seen[name] {
				continue
			}
			seen[name] = true
		}
		row := map[string]any{"cluster": w.Cluster, "namespace": w.Namespace, "kind": w.Kind, "workload": w.Name}
		for k, v := range it {
			row[k] = v
		}
		rows = append(rows, row)
	}
	return rows, resp.Total > len(resp.Items), check, nil
}

func workloadFilter(in QueryWorkloadVulnInput) (map[string]any, error) {
	f := map[string]any{}
	// The list filters on "workload"; its "name" key is the CVE name.
	if err := nameFilters(f, map[string][2]string{
		"cluster": {"cluster", in.Cluster}, "namespace": {"namespace", in.Namespace}, "workload": {"workload", in.Workload},
	}); err != nil {
		return nil, err
	}
	for k, v := range map[string]string{
		"kind": contract.VulnWorkloadKind(in.Kind),
		// The workload list joins the CVE table, so with a CVE set the page holds only workloads
		// that have it and the fan-out skips the rest (measured on dev: CVE-2024-1086 -> 2 of 184 workloads).
		"cveName": contract.VulnName(in.CVE),
	} {
		if v != "" {
			f[k] = v
		}
	}
	return f, nil
}

func workloadVulnNote(workloads, empty, cut int) string {
	parts := []string{fmt.Sprintf("page covers %d workloads; total counts workloads, not rows", workloads)}
	if empty > 0 {
		parts = append(parts, fmt.Sprintf("%d of them have no matching CVEs", empty))
	}
	if cut > 0 {
		// The cap is on backend findings (one per CVE and package), before the per-CVE dedupe.
		parts = append(parts, fmt.Sprintf("%d workloads have more than %d matching findings (a CVE in several packages is several findings), only the first %d findings are shown so some CVEs may be missing (narrow with severity or cve)", cut, workloadVulnsMaxPerWorkload, workloadVulnsMaxPerWorkload))
	}
	return strings.Join(parts, "; ")
}

func (s *Server) QueryWorkloadVulnerabilities(ctx context.Context, req *mcp.CallToolRequest, in QueryWorkloadVulnInput) (*mcp.CallToolResult, QueryResult, error) {
	return s.call(ctx, req, "query_workload_vulnerabilities", in, func(ctx context.Context, ident armo.Identity) (QueryResult, error) {
		return s.queryWorkloadVulnerabilities(ctx, ident, in)
	})
}
