//go:build contracttest

// Package contract checks internal/contract against a live ARMO backend.
//
// internal/contract is the MCP's table of the exact text the backend matches.
// The backend does not reject a value it does not know: it answers 200 with
// zero rows. So if the backend ever changes a value or its casing, every tool
// that filters on it starts to return "nothing found", silently. These tests
// are how that drift gets noticed.
//
// They call the backend directly with an access key, read-only. Build-tagged
// (`contracttest`) so they never run in the unit `go test ./...` path. Run with:
//
//	make contract-test
//
// after exporting ARMOMCP_CONTRACT_BASE_URL / _GUID / _KEY. The account needs
// data: a check that finds no rows to work with skips, it does not pass.
package contract

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/armosec/armo-mcp/internal/armo"
	"github.com/armosec/armo-mcp/internal/contract"
)

type env struct {
	baseURL string
	ident   armo.Identity
}

func loadEnv(t *testing.T) env {
	t.Helper()
	e := env{
		baseURL: os.Getenv("ARMOMCP_CONTRACT_BASE_URL"),
		ident: armo.Identity{
			CustomerGUID: os.Getenv("ARMOMCP_CONTRACT_GUID"),
			APIKey:       os.Getenv("ARMOMCP_CONTRACT_KEY"),
		},
	}
	if e.baseURL == "" || e.ident.CustomerGUID == "" || e.ident.APIKey == "" {
		t.Skip("contract test skipped: set ARMOMCP_CONTRACT_BASE_URL/_GUID/_KEY to run")
	}
	return e
}

// list sends one request on a client of its own: some checks expect the backend
// to fail, and a shared client's circuit breaker would open on those.
func (e env) list(req armo.ListRequest) (*armo.ListResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if req.PageSize == 0 {
		req.PageSize = 1
	}
	return armo.New(e.baseURL, &http.Client{}).List(ctx, e.ident, req)
}

func (e env) total(t *testing.T, path string, filter map[string]any) int {
	t.Helper()
	req := armo.ListRequest{Path: path}
	if len(filter) > 0 {
		req.InnerFilters = []map[string]any{filter}
	}
	resp, err := e.list(req)
	if err != nil {
		t.Fatalf("%s %v: %v", path, filterKeys(filter), err)
	}
	return resp.Total
}

// filterKeys names a filter without its values, which can be account data.
func filterKeys(f map[string]any) []string {
	keys := make([]string, 0, len(f))
	for k := range f {
		keys = append(keys, k)
	}
	return keys
}

// otherCase returns v in a casing the backend does not use for it.
func otherCase(v string) string {
	if lower := strings.ToLower(v); lower != v {
		return lower
	}
	return strings.ToUpper(v)
}

func merge(a, b map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

type enumCheck struct {
	name  string
	path  string
	field string // backend filter name
	enum  contract.Enum
	// rowField is the field on a returned row that holds the value; empty skips the row check.
	rowField string
	// scope returns filters every request needs, or skips the test.
	scope func(t *testing.T, e env) map[string]any
	// wrongCaseMayFail is set where the backend answers a wrong-case value with an error instead of zero rows.
	wrongCaseMayFail bool
}

var enumChecks = []enumCheck{
	{name: "vulnerability severity", path: "/vulnerability_v2/vulnerability/list", field: "severity", enum: contract.VulnSeverity, rowField: "severity"},
	{name: "incident severity", path: "/runtime/incidents", field: "incidentSeverity", enum: contract.IncidentSeverity, rowField: "incidentSeverity"},
	{name: "risk severity", path: "/securityrisks/list", field: "severity", enum: contract.RiskSeverity, rowField: "severity"},
	{name: "cloud account provider", path: "/cloudposture/accounts", field: "provider", enum: contract.CloudProvider, rowField: "provider"},
	{name: "incident status", path: "/runtime/incidents", field: "status", enum: contract.IncidentStatus, rowField: "status"},
	{name: "posture control status", path: "/posture/controls", field: "statusText", enum: contract.PostureStatus, rowField: "statusText", scope: postureLatestScope},
	{name: "inventory status", path: "/inventory/list", field: "status", enum: contract.InventoryStatus, rowField: "status"},
	{name: "inventory risk factor", path: "/inventory/list", field: "riskFactors", enum: contract.RiskFactor},
	{name: "cloud control severity", path: "/cloudposture/controls", field: "severity", enum: contract.CloudSeverity, rowField: "severity", scope: cloudReportScope, wrongCaseMayFail: true},
}

// postureLatestScope is the scope query_posture always sends.
func postureLatestScope(*testing.T, env) map[string]any {
	return map[string]any{"isLastScan": "1"}
}

// cloudReportScope scopes cloud controls to one account's latest report, as the
// tool does: an unscoped query reads every historical report and times out.
func cloudReportScope(t *testing.T, e env) map[string]any {
	t.Helper()
	resp, err := e.list(armo.ListRequest{Path: "/cloudposture/accounts", PageSize: 50})
	if err != nil {
		t.Fatalf("cloud accounts: %v", err)
	}
	for _, raw := range resp.Items {
		var a struct {
			ReportGUID string `json:"reportGUID"`
		}
		if json.Unmarshal(raw, &a) == nil && a.ReportGUID != "" {
			return map[string]any{"reportGUID": a.ReportGUID}
		}
	}
	t.Skip("no cloud account with a scan report in this account")
	return nil
}

// TestEnumValues: every value in the table is accepted, the table still matches
// the data, and a wrong-case value still matches nothing.
func TestEnumValues(t *testing.T) {
	e := loadEnv(t)
	for _, c := range enumChecks {
		t.Run(c.name, func(t *testing.T) {
			var scope map[string]any
			if c.scope != nil {
				scope = c.scope(t, e)
			}
			all := e.total(t, c.path, scope)
			if all == 0 {
				t.Skipf("no rows on %s in this account", c.path)
			}

			matched := 0
			for _, v := range c.enum.Values {
				n := e.total(t, c.path, merge(scope, map[string]any{c.field: v}))
				t.Logf("%s=%s: %d rows", c.field, v, n)
				matched += n
			}
			if matched == 0 {
				t.Errorf("%s has %d rows but no value of %v matches any: the backend's values have changed", c.path, all, c.enum.Values)
			}

			// A value on a row that the table lacks would be rejected by the MCP although the backend has it.
			if c.rowField != "" {
				resp, err := e.list(armo.ListRequest{Path: c.path, PageSize: 50, InnerFilters: scopeFilters(scope)})
				if err != nil {
					t.Fatalf("%s: %v", c.path, err)
				}
				for _, raw := range resp.Items {
					var row map[string]any
					if json.Unmarshal(raw, &row) != nil {
						continue
					}
					got, ok := row[c.rowField].(string)
					if !ok || got == "" {
						continue
					}
					if !contains(c.enum.Values, got) {
						t.Errorf("a row has %s=%q, which is not in the table %v", c.rowField, got, c.enum.Values)
					}
				}
			}

			// The reason the table exists. If this starts to match, the backend has become
			// case-insensitive and the note in internal/contract is out of date (not harmful).
			for _, v := range c.enum.Values {
				if n := e.total(t, c.path, merge(scope, map[string]any{c.field: v})); n == 0 {
					continue
				}
				wrong := otherCase(v)
				req := armo.ListRequest{Path: c.path, InnerFilters: []map[string]any{merge(scope, map[string]any{c.field: wrong})}}
				resp, err := e.list(req)
				switch {
				case err != nil && c.wrongCaseMayFail:
					t.Logf("%s=%s: backend error, as documented: %v", c.field, wrong, err)
				case err != nil:
					t.Errorf("%s=%s: unexpected backend error: %v", c.field, wrong, err)
				case resp.Total != 0:
					t.Errorf("%s=%s matched %d rows: the backend no longer matches case-sensitively", c.field, wrong, resp.Total)
				}
				break
			}
		})
	}
}

func scopeFilters(scope map[string]any) []map[string]any {
	if len(scope) == 0 {
		return nil
	}
	return []map[string]any{scope}
}

func contains(vs []string, v string) bool {
	for _, x := range vs {
		if x == v {
			return true
		}
	}
	return false
}

// TestIncidentSeverityFilterName: /runtime/incidents filters on incidentSeverity.
// The name "severity" is accepted and matches nothing.
func TestIncidentSeverityFilterName(t *testing.T) {
	e := loadEnv(t)
	for _, v := range contract.IncidentSeverity.Values {
		if e.total(t, "/runtime/incidents", map[string]any{"incidentSeverity": v}) == 0 {
			continue
		}
		if n := e.total(t, "/runtime/incidents", map[string]any{"severity": v}); n != 0 {
			t.Errorf("filter name severity matched %d incidents: the backend now accepts it", n)
		}
		return
	}
	t.Skip("no incidents in this account")
}

// TestVulnNameIsUpperCase: CVE IDs are stored upper case, which is what contract.VulnName sends.
func TestVulnNameIsUpperCase(t *testing.T) {
	e := loadEnv(t)
	const path = "/vulnerability_v2/vulnerability/list"
	resp, err := e.list(armo.ListRequest{Path: path, PageSize: 50})
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range resp.Items {
		var row struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(raw, &row) != nil || !strings.HasPrefix(row.Name, "CVE-") {
			continue
		}
		if got := contract.VulnName(strings.ToLower(row.Name)); got != row.Name {
			t.Fatalf("VulnName does not restore a stored CVE ID")
		}
		if e.total(t, path, map[string]any{"name": row.Name}) == 0 {
			t.Errorf("filtering by a stored CVE ID matched nothing")
		}
		if n := e.total(t, path, map[string]any{"name": strings.ToLower(row.Name)}); n != 0 {
			t.Errorf("a lower-case CVE ID matched %d rows: the backend no longer matches case-sensitively", n)
		}
		return
	}
	t.Skip("no CVE findings in this account")
}

// TestVulnWorkloadKindIsLowerCase: /vulnerability_v2 stores workload kinds lower
// case, which is what contract.VulnWorkloadKind sends.
func TestVulnWorkloadKindIsLowerCase(t *testing.T) {
	e := loadEnv(t)
	const path = "/vulnerability_v2/workload/list"
	resp, err := e.list(armo.ListRequest{Path: path, PageSize: 50, Extra: map[string]any{"orderBy": "resourceHash:asc"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Items) == 0 {
		t.Skip("no workloads in this account")
	}
	for _, raw := range resp.Items {
		var row struct {
			Kind string `json:"kind"`
		}
		if json.Unmarshal(raw, &row) != nil || row.Kind == "" {
			continue
		}
		if row.Kind != contract.VulnWorkloadKind(row.Kind) {
			t.Fatalf("a workload has kind %q, which is not lower case", row.Kind)
		}
	}
	var first struct {
		Kind string `json:"kind"`
	}
	_ = json.Unmarshal(resp.Items[0], &first)
	if first.Kind == "" {
		t.Skip("first workload has no kind")
	}
	if e.total(t, path, map[string]any{"kind": first.Kind}) == 0 {
		t.Errorf("filtering by a stored kind matched nothing")
	}
	title := strings.ToUpper(first.Kind[:1]) + first.Kind[1:]
	if n := e.total(t, path, map[string]any{"kind": title}); n != 0 {
		t.Errorf("kind %q matched %d workloads: the backend no longer matches case-sensitively", title, n)
	}
}

// nameChecks are the free-text name filters the tools send through contract.Name.
// field is the filter name, key the row field holding a stored value for it.
var nameChecks = []struct {
	path  string
	field string
	key   string
	scope func(t *testing.T, e env) map[string]any
}{
	{path: "/vulnerability_v2/workload/list", field: "cluster", key: "cluster"},
	{path: "/vulnerability_v2/workload/list", field: "namespace", key: "namespace"},
	{path: "/vulnerability_v2/workload/list", field: "workload", key: "name"},
	{path: "/vulnerability_v2/vulnerability/list", field: "cluster", key: "cluster"},
	{path: "/vulnerability_v2/vulnerability/list", field: "namespace", key: "namespace"},
	{path: "/posture/controls", field: "frameworkName", key: "frameworkName", scope: func(*testing.T, env) map[string]any { return map[string]any{"isLastScan": "1"} }},
	{path: "/cloudposture/controls", field: "frameworkName", key: "frameworkName", scope: cloudReportScope},
	{path: "/inventory/list", field: "cluster", key: "cluster"},
	{path: "/inventory/list", field: "namespace", key: "namespace"},
	{path: "/inventory/list", field: "kind", key: "kind"},
	{path: "/inventory/list", field: "provider", key: "provider"},
	{path: "/securityrisks/list", field: "category", key: "category"},
	{path: "/vulnerability_v2/image/list", field: "registry", key: "registry"},
	{path: "/cloudposture/frameworks", field: "frameworkName", key: "name"},
}

// contract.Name must match a stored name whatever its letter case, on every
// endpoint whose tool uses it. Stored values are read from the workload list
// (for the vulnerability list, whose rows are CVEs) or from the endpoint itself.
func TestNamesMatchInAnyLetterCase(t *testing.T) {
	e := loadEnv(t)
	for _, c := range nameChecks {
		t.Run(c.path+" "+c.field, func(t *testing.T) {
			var scope map[string]any
			if c.scope != nil {
				scope = c.scope(t, e)
			}
			// A backend that ignores the filter key returns every row for any name,
			// which would also pass the case check below.
			none, err := contract.Name(c.field, "zz-no-such-name-armo-mcp")
			if err != nil {
				t.Fatal(err)
			}
			if n := e.total(t, c.path, merge(scope, map[string]any{c.field: none})); n != 0 {
				t.Fatalf("%s=<no such name> matched %d rows: the backend ignores this filter key", c.field, n)
			}
			source := c.path
			if strings.HasSuffix(c.path, "/vulnerability/list") {
				source = "/vulnerability_v2/workload/list"
			}
			req := armo.ListRequest{Path: source, PageSize: 50}
			if source == c.path && scope != nil {
				req.InnerFilters = []map[string]any{scope}
			}
			resp, err := e.list(req)
			if err != nil {
				t.Fatal(err)
			}
			for _, raw := range resp.Items {
				var row map[string]any
				_ = json.Unmarshal(raw, &row)
				stored, _ := row[c.key].(string)
				if stored == "" || otherCase(stored) == stored || strings.ContainsAny(stored, ",|") {
					continue
				}
				exact := e.total(t, c.path, merge(scope, map[string]any{c.field: stored}))
				if exact == 0 {
					continue // a workload with no findings; try another row
				}
				if n := e.total(t, c.path, merge(scope, map[string]any{c.field: otherCase(stored)})); n != 0 {
					t.Logf("the backend now matches %s without the flag (%d rows)", c.field, n)
				}
				name, err := contract.Name(c.field, otherCase(stored))
				if err != nil {
					t.Fatal("contract.Name rejected a stored name")
				}
				if n := e.total(t, c.path, merge(scope, map[string]any{c.field: name})); n != exact {
					t.Errorf("contract.Name in another letter case matched %d rows, the stored name matches %d", n, exact)
				}
				return
			}
			t.Skip("no usable stored name in this account")
		})
	}
}

// query_posture always sends isLastScan "1". It must select a strict subset on
// an account with scan history, and never nothing.
func TestPostureLatestScanFilter(t *testing.T) {
	e := loadEnv(t)
	all := e.total(t, "/posture/controls", nil)
	latest := e.total(t, "/posture/controls", map[string]any{"isLastScan": "1"})
	if all == 0 {
		t.Skip("no posture data in this account")
	}
	if latest == 0 || latest > all {
		t.Errorf("isLastScan=1 matched %d of %d control rows", latest, all)
	}
}

// query_incidents shows the top-level status. It must exist on incident rows.
func TestIncidentRowsCarryStatus(t *testing.T) {
	e := loadEnv(t)
	resp, err := e.list(armo.ListRequest{Path: "/runtime/incidents", PageSize: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Items) == 0 {
		t.Skip("no incidents in this account")
	}
	var row map[string]any
	_ = json.Unmarshal(resp.Items[0], &row)
	if s, _ := row["status"].(string); s == "" {
		t.Errorf("incident row has no top-level status")
	}
}

// query_posture sorts with this orderBy. The backend drops a field it does not
// know without an error, so the check is that failed controls really come first.
func TestPostureOrderPutsFailedFirst(t *testing.T) {
	e := loadEnv(t)
	resp, err := e.list(armo.ListRequest{Path: "/posture/controls", PageSize: 50,
		InnerFilters: []map[string]any{{"isLastScan": "1"}}, Extra: map[string]any{"orderBy": "failedResourcesCount:desc,id:asc"}})
	if err != nil {
		t.Fatal(err)
	}
	prev := -1
	seenOther := false
	failed := 0
	for _, raw := range resp.Items {
		var row struct {
			StatusText string `json:"statusText"`
			Failed     int    `json:"failedResourcesCount"`
		}
		if json.Unmarshal(raw, &row) != nil {
			continue
		}
		if prev >= 0 && row.Failed > prev {
			t.Fatalf("rows are not sorted by failedResourcesCount: %d after %d", row.Failed, prev)
		}
		prev = row.Failed
		if row.StatusText == "failed" {
			failed++
			if seenOther {
				t.Errorf("a failed control comes after a control that is not failed")
			}
		} else {
			seenOther = true
		}
	}
	if failed == 0 {
		t.Skip("no failed control on the first page")
	}
}

// query_incidents sends its time window as since/until in the body (RFC 3339),
// which the backend applies to creationTimestamp. A window must narrow the result,
// and every row must fall inside it.
func TestIncidentTimeWindow(t *testing.T) {
	e := loadEnv(t)
	all := e.total(t, "/runtime/incidents", nil)
	if all == 0 {
		t.Skip("no incidents in this account")
	}
	now := time.Now().UTC()
	since := now.Add(-7 * 24 * time.Hour)
	resp, err := e.list(armo.ListRequest{Path: "/runtime/incidents", PageSize: 50,
		Extra: map[string]any{"since": since.Format(time.RFC3339), "until": now.Format(time.RFC3339)}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Total > all {
		t.Errorf("a 7-day window matched %d of %d incidents", resp.Total, all)
	}
	for _, raw := range resp.Items {
		var row struct {
			Created time.Time `json:"creationTimestamp"`
		}
		if json.Unmarshal(raw, &row) != nil || row.Created.IsZero() {
			t.Errorf("an incident row has no creationTimestamp")
			continue
		}
		if row.Created.Before(since.Add(-time.Minute)) {
			t.Errorf("an incident created at %s is outside the window since %s", row.Created, since)
		}
	}
	// An empty window matches nothing: the backend reads since/until, it does not ignore them.
	future := now.Add(24 * time.Hour)
	empty, err := e.list(armo.ListRequest{Path: "/runtime/incidents",
		Extra: map[string]any{"since": future.Format(time.RFC3339), "until": future.Add(time.Hour).Format(time.RFC3339)}})
	if err != nil {
		t.Fatal(err)
	}
	if empty.Total != 0 {
		t.Errorf("a window in the future matched %d incidents: since/until are ignored", empty.Total)
	}
}

// query_incidents filters on clusterName and workloadNamespace
// with the stored text. Each must select the row it was taken from.
func TestIncidentNameFilters(t *testing.T) {
	e := loadEnv(t)
	resp, err := e.list(armo.ListRequest{Path: "/runtime/incidents", PageSize: 50})
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"clusterName", "workloadNamespace"} {
		t.Run(field, func(t *testing.T) {
			for _, raw := range resp.Items {
				var row map[string]any
				if json.Unmarshal(raw, &row) != nil {
					continue
				}
				v, _ := row[field].(string)
				if v == "" {
					continue
				}
				if n := e.total(t, "/runtime/incidents", map[string]any{field: v}); n == 0 {
					t.Errorf("%s from a row matches no incident", field)
				}
				return
			}
			t.Skipf("no incident row with %s", field)
		})
	}
}

// The per-workload summary of query_workload_vulnerabilities takes its CVE
// counts from severityStats on the workload row, and its top CVEs from the
// vulnerability list sorted worst first. Both are checked here.
func TestWorkloadRowsCarryCVEsPerSeverity(t *testing.T) {
	e := loadEnv(t)
	resp, err := e.list(armo.ListRequest{Path: "/vulnerability_v2/workload/list", Extra: map[string]any{"orderBy": "criticalCount:desc"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Items) == 0 {
		t.Skip("no workloads in this account")
	}
	var row struct {
		Cluster       string              `json:"cluster"`
		Namespace     string              `json:"namespace"`
		Name          string              `json:"name"`
		SeverityStats map[string][]string `json:"severityStats"`
	}
	if err := json.Unmarshal(resp.Items[0], &row); err != nil {
		t.Fatalf("workload row: %v", err)
	}
	if len(row.SeverityStats) == 0 {
		t.Fatal("workload row has no severityStats")
	}
	for sev := range row.SeverityStats {
		if _, err := contract.VulnSeverity.Normalize(sev); err != nil {
			t.Errorf("severityStats key %q is not a known severity", sev)
		}
	}

	// cves_by_severity is documented as not affected by the cve filter: the row of
	// the same workload must list the same CVEs when the list is filtered by one.
	distinct := func(stats map[string][]string) (n int, one string) {
		for _, ids := range stats {
			n += len(ids)
			if len(ids) > 0 {
				one = ids[0]
			}
		}
		return n, one
	}
	all, cve := distinct(row.SeverityStats)
	if cve != "" {
		byCVE, err := e.list(armo.ListRequest{Path: "/vulnerability_v2/workload/list", InnerFilters: []map[string]any{
			{"cluster": row.Cluster, "namespace": row.Namespace, "workload": row.Name, "cveName": cve}}})
		if err != nil {
			t.Fatalf("workload list with a CVE filter: %v", err)
		}
		if len(byCVE.Items) == 0 {
			t.Fatal("the workload is missing from its own CVE's workload list")
		}
		var filtered struct {
			SeverityStats map[string][]string `json:"severityStats"`
		}
		_ = json.Unmarshal(byCVE.Items[0], &filtered)
		if got, _ := distinct(filtered.SeverityStats); got != all {
			t.Errorf("severityStats lists %d CVEs with a CVE filter and %d without: the row follows the filter", got, all)
		}
	}

	vulns, err := e.list(armo.ListRequest{
		Path: "/vulnerability_v2/vulnerability/list", PageSize: 30,
		InnerFilters: []map[string]any{{"cluster": row.Cluster, "namespace": row.Namespace, "workload": row.Name}},
		Extra:        map[string]any{"orderBy": "severityScore:desc,epssInfo.epss:desc"},
	})
	if err != nil {
		t.Fatalf("sorted vulnerability list: %v", err)
	}
	last := -1.0
	for i, raw := range vulns.Items {
		var v struct {
			SeverityScore float64 `json:"severityScore"`
		}
		_ = json.Unmarshal(raw, &v)
		if i > 0 && v.SeverityScore > last {
			t.Fatalf("row %d has severityScore %v after %v: the list is not sorted worst first", i, v.SeverityScore, last)
		}
		last = v.SeverityScore
	}
}

// A filtered query that matches nothing lists the names the account has
// (internal/tools/names.go). That needs each lookup below to answer with the
// names the list rows carry.
func TestUniqueValuesListStoredNames(t *testing.T) {
	e := loadEnv(t)
	for _, c := range []struct {
		lookup, field string
		list, key     string
		scope         map[string]any
	}{
		{"/uniqueValues/vulnerability_v2/workload", "cluster", "/vulnerability_v2/workload/list", "cluster", nil},
		{"/uniqueValues/vulnerability_v2/workload", "namespace", "/vulnerability_v2/workload/list", "namespace", nil},
		{"/uniqueValues/posture/controls", "frameworkName", "/posture/controls", "frameworkName", map[string]any{"isLastScan": "1"}},
	} {
		t.Run(c.lookup+" "+c.field, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			have, err := armo.New(e.baseURL, &http.Client{}).UniqueValues(ctx, e.ident, c.lookup, c.field, scopeFilters(c.scope))
			if err != nil {
				t.Fatal(err)
			}
			if len(have) == 0 {
				t.Skip("no values in this account")
			}
			if len(have) >= armo.UniqueValuesPage {
				t.Skipf("%d values or more: the list may be cut, so a row's name can be missing from it", armo.UniqueValuesPage)
			}
			resp, err := e.list(armo.ListRequest{Path: c.list, PageSize: 50, InnerFilters: scopeFilters(c.scope)})
			if err != nil {
				t.Fatal(err)
			}
			checked := 0
			for _, raw := range resp.Items {
				var row map[string]any
				_ = json.Unmarshal(raw, &row)
				stored, _ := row[c.key].(string)
				if stored == "" {
					continue
				}
				checked++
				if !contains(have, stored) {
					t.Fatalf("a %s on a %s row is missing from the %d values of %s", c.key, c.list, len(have), c.lookup)
				}
			}
			if checked == 0 {
				t.Skip("no row with a name to compare")
			}
		})
	}
}

// filterApplies are filters whose rows do not hold the stored value under the
// filter name (risks carry only counts, attack chains nest the namespace), so
// the value is read from another list. Some backends ignore an unknown filter
// key and return every row, so each check also sends a name no account has.
var filterApplies = []struct {
	path, respKey, field string
	source, sourceKey    string
}{
	{path: "/securityrisks/list", field: "cluster", source: "/inventory/list", sourceKey: "cluster"},
	{path: "/securityrisks/list", field: "namespace", source: "/inventory/list", sourceKey: "namespace"},
	{path: "/vulnerability_v2/image/list", field: "cluster", source: "/inventory/list", sourceKey: "cluster"},
	{path: "/vulnerability_v2/image/list", field: "namespace", source: "/inventory/list", sourceKey: "namespace"},
	{path: "/attackchains", respKey: "attackChains", field: "clusterName", source: "/inventory/list", sourceKey: "cluster"},
	{path: "/attackchains", respKey: "attackChains", field: "namespace", source: "/inventory/list", sourceKey: "namespace"},
	{path: "/inventory/list", field: "status", source: "/inventory/list", sourceKey: "status"},
}

// TestToolFiltersApply: a stored value in another letter case, through
// contract.Name, matches rows, and a name that does not exist matches none.
func TestToolFiltersApply(t *testing.T) {
	e := loadEnv(t)
	for _, c := range filterApplies {
		t.Run(c.path+" "+c.field, func(t *testing.T) {
			count := func(f map[string]any) (int, error) {
				resp, err := e.list(armo.ListRequest{Path: c.path, ResponseKey: c.respKey, PageSize: 1, InnerFilters: []map[string]any{f}})
				if err != nil {
					return 0, err
				}
				return resp.Total, nil
			}
			none, err := contract.Name(c.field, "zz-no-such-name-armo-mcp")
			if err != nil {
				t.Fatal(err)
			}
			if n, err := count(map[string]any{c.field: none}); err != nil || n != 0 {
				t.Fatalf("%s=<no such name>: %d rows, err %v: the backend ignores this filter key", c.field, n, err)
			}
			resp, err := e.list(armo.ListRequest{Path: c.source, PageSize: 50})
			if err != nil {
				t.Fatal(err)
			}
			for _, raw := range resp.Items {
				var row map[string]any
				_ = json.Unmarshal(raw, &row)
				stored, _ := row[c.sourceKey].(string)
				if stored == "" || strings.ContainsAny(stored, ",|") {
					continue
				}
				name, err := contract.Name(c.field, otherCase(stored))
				if err != nil {
					t.Fatal("contract.Name rejected a stored name")
				}
				n, err := count(map[string]any{c.field: name})
				if err != nil {
					t.Fatalf("%s in another letter case: %v", c.field, err)
				}
				if n > 0 {
					return
				}
			}
			t.Skip("no stored value with rows here in this account")
		})
	}
}

// sortChecks pairs each list endpoint with the sort parameter its tool sends.
// The sort keys are copied from internal/tools/sort.go (an internal package of
// another directory); keep them in step.
var sortChecks = []struct {
	path   string
	orders []string
	scope  map[string]any
	extra  map[string]any
}{
	{path: "/runtime/incidents", orders: []string{"creationTimestamp:desc,guid:asc", "creationTimestamp:asc,guid:asc"}, extra: incidentWeek()},
	{path: "/vulnerability_v2/vulnerability/list", orders: []string{"severityScore:desc,epssInfo.epss:desc,id:asc", "epssInfo.epss:desc,id:asc", "name:asc,id:asc"}},
	{path: "/securityrisks/list", orders: []string{"severity:desc,affectedResourcesCount:desc,securityRiskID:asc", "affectedResourcesCount:desc,securityRiskID:asc", "lastUpdated:desc,securityRiskID:asc", "securityRiskName:asc,securityRiskID:asc"}},
	{path: "/vulnerability_v2/image/list", orders: []string{"criticalCount:desc,highCount:desc,digest:asc", "highCount:desc,digest:asc", "workloadsCount:desc,digest:asc", "lastScanTime:desc,digest:asc", "repository:asc,digest:asc"}},
	{path: "/inventory/list", orders: []string{"cluster:asc,namespace:asc,workloadName:asc,kind:asc", "namespace:asc,workloadName:asc,cluster:asc,kind:asc", "workloadName:asc,cluster:asc,namespace:asc,kind:asc", "kind:asc,cluster:asc,namespace:asc,workloadName:asc"}},
	{path: "/posture/controls", scope: map[string]any{"isLastScan": "1"}, orders: []string{"failedResourcesCount:desc,id:asc", "baseScore:desc,id:asc", "complianceScore:asc,id:asc", "name:asc,id:asc"}},
	{path: "/cloudposture/accounts", orders: []string{"failedResources:desc,cloudAccountGUID:asc", "criticalSeverityResources:desc,highSeverityResources:desc,cloudAccountGUID:asc", "accountName:asc,cloudAccountGUID:asc"}},
}

// TestSortOrdersAccepted: every order a tool can send is accepted and keeps the
// row count. An unknown sort field is a 500 on some endpoints; on the
// vulnerability list one (workloadsCount) returned zero rows.
func TestSortOrdersAccepted(t *testing.T) {
	e := loadEnv(t)
	for _, c := range sortChecks {
		t.Run(c.path, func(t *testing.T) {
			base, err := e.list(armo.ListRequest{Path: c.path, PageSize: 3, InnerFilters: scopeFilters(c.scope), Extra: c.extra})
			if err != nil {
				t.Fatal(err)
			}
			all := base.Total
			if all == 0 {
				t.Skipf("no rows on %s in this account", c.path)
			}
			for _, o := range c.orders {
				extra := map[string]any{"orderBy": o}
				for k, v := range c.extra {
					extra[k] = v
				}
				resp, err := e.list(armo.ListRequest{Path: c.path, PageSize: 3, InnerFilters: scopeFilters(c.scope), Extra: extra})
				if err != nil {
					t.Errorf("orderBy %s: %v", o, err)
					continue
				}
				// Live data moves between calls (inventory gains rows as workloads start),
				// so allow a small drift; the failure this guards against is losing the rows.
				if diff := resp.Total - all; resp.Total == 0 || diff*20 > all || -diff*20 > all {
					t.Errorf("orderBy %s: %d rows, %d without it", o, resp.Total, all)
				}
			}
		})
	}
}

// incidentWeek is the default window query_incidents sends: unscoped, the
// incident list is slow, and the tool never reads it that way.
func incidentWeek() map[string]any {
	now := time.Now().UTC()
	return map[string]any{"since": now.Add(-7 * 24 * time.Hour).Format(time.RFC3339), "until": now.Format(time.RFC3339)}
}
