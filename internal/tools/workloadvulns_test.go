package tools

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/armosec/armo-mcp/internal/armo"
)

func TestQueryWorkloadVulnerabilitiesFlattensPerWorkload(t *testing.T) {
	var mu sync.Mutex
	var wlBody map[string]any
	cveBodies := map[string]map[string]any{}
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(b, &body)
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/vulnerability_v2/workload/list"):
			wlBody = body
			_, _ = io.WriteString(w, `{"response":[
				{"cluster":"c1","namespace":"ns1","kind":"deployment","name":"web"},
				{"cluster":"c1","namespace":"ns2","kind":"deployment","name":"empty"}],"total":{"value":7}}`)
		case strings.HasSuffix(r.URL.Path, "/vulnerability_v2/vulnerability/list"):
			f := body["innerFilters"].([]any)[0].(map[string]any)
			cveBodies[f["workload"].(string)] = f
			if f["workload"] == "web" {
				// CVE-1 twice (two packages): one row. cvssInfo must be projected away.
				_, _ = io.WriteString(w, `{"response":[
					{"name":"CVE-1","severity":"High","exploitable":"Known Exploited","isRelevant":"Yes","epssInfo":{"epss":0.9,"percentile":1},"cvssInfo":{"n":1}},
					{"name":"CVE-1","severity":"High","exploitable":"Known Exploited","isRelevant":"Yes"},
					{"name":"CVE-2","severity":"Low"}],"total":{"value":3}}`)
				return
			}
			_, _ = io.WriteString(w, `{"response":[],"total":{"value":0}}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	})
	defer closeFn()

	yes := true
	out, err := s.queryWorkloadVulnerabilities(context.Background(), armo.Identity{CustomerGUID: "g", APIKey: "k"},
		QueryWorkloadVulnInput{Cluster: "c1", Kind: "Deployment", Workload: "web", InUse: &yes, Exploitable: &yes, Page: 2, PageSize: 50, AllCVEs: true})
	if err != nil {
		t.Fatal(err)
	}
	// workload list: cluster and lowercased kind filters, page 2 (the backend's pageNum is 1-based), size clamped to the max, stable order
	wf := wlBody["innerFilters"].([]any)[0].(map[string]any)
	if wf["cluster"] != "c1|equal&ignorecase" || wf["kind"] != "deployment" || wf["workload"] != "web|equal&ignorecase" || len(wf) != 3 {
		t.Errorf("workload filter = %v", wf)
	}
	if wlBody["pageNum"] != float64(2) || wlBody["orderBy"] != "resourceHash:asc" || wlBody["pageSize"] != float64(workloadVulnsMaxPageSize) {
		t.Errorf("paging = %v / %v", wlBody["pageNum"], wlBody["pageSize"])
	}
	// each workload gets its own scoped CVE call with the CVE filters
	web := cveBodies["web"]
	if web["namespace"] != "ns1" || web["cluster"] != "c1" || web["isRelevant"] != "Yes" || web["exploitable"] != "Known Exploited,High Likelihood" {
		t.Errorf("cve filter for web = %v", web)
	}
	if _, ok := cveBodies["empty"]; !ok {
		t.Errorf("workload without CVEs was not queried")
	}
	// total counts workloads; rows are flattened and deduplicated
	if out.Total != 7 || out.Page != 2 || out.Count != 2 {
		t.Fatalf("meta = %+v", out)
	}
	row := out.Items[0]
	if row["workload"] != "web" || row["namespace"] != "ns1" || row["kind"] != "deployment" || row["cluster"] != "c1" || row["name"] != "CVE-1" {
		t.Errorf("row = %+v", row)
	}
	if _, dropped := row["cvssInfo"]; dropped {
		t.Errorf("summary projection should drop cvssInfo: %+v", row)
	}
	if !strings.Contains(out.Note, "1 of them have no matching CVEs") {
		t.Errorf("note = %q", out.Note)
	}
}

func TestQueryWorkloadVulnerabilitiesFlagsTruncation(t *testing.T) {
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/workload/list") {
			_, _ = io.WriteString(w, `{"response":[{"cluster":"c","namespace":"n","kind":"deployment","name":"big"}],"total":{"value":1}}`)
			return
		}
		_, _ = io.WriteString(w, `{"response":[{"name":"CVE-1"}],"total":{"value":5000}}`)
	})
	defer closeFn()
	out, err := s.queryWorkloadVulnerabilities(context.Background(), armo.Identity{CustomerGUID: "g", APIKey: "k"}, QueryWorkloadVulnInput{AllCVEs: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Note, "only the 100 worst findings are shown") {
		t.Errorf("note = %q", out.Note)
	}
}

func TestQueryWorkloadVulnerabilitiesCVENarrowsTheWorkloadList(t *testing.T) {
	var mu sync.Mutex
	var wlBody map[string]any
	cveCalls := 0
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(b, &body)
		mu.Lock()
		defer mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/workload/list") {
			wlBody = body
			// The backend already filtered the page on the CVE: only one workload has it.
			_, _ = io.WriteString(w, `{"response":[{"cluster":"c","namespace":"n","kind":"deployment","name":"has-it"}],"total":{"value":1}}`)
			return
		}
		cveCalls++
		f := body["innerFilters"].([]any)[0].(map[string]any)
		if f["workload"] != "has-it" || f["name"] != "CVE-2024-1086" {
			t.Errorf("cve call filter = %v", f)
		}
		_, _ = io.WriteString(w, `{"response":[{"name":"CVE-2024-1086","severity":"High"}],"total":{"value":1}}`)
	})
	defer closeFn()
	out, err := s.queryWorkloadVulnerabilities(context.Background(), armo.Identity{CustomerGUID: "g", APIKey: "k"},
		QueryWorkloadVulnInput{CVE: "CVE-2024-1086"})
	if err != nil {
		t.Fatal(err)
	}
	// the CVE goes to the workload list as cveName, so total counts only workloads that have it
	wf := wlBody["innerFilters"].([]any)[0].(map[string]any)
	if wf["cveName"] != "CVE-2024-1086" || len(wf) != 1 {
		t.Errorf("workload filter = %v", wf)
	}
	if cveCalls != 1 || out.Total != 1 || out.Count != 1 || out.Items[0]["workload"] != "has-it" {
		t.Errorf("calls=%d meta=%+v", cveCalls, out)
	}
}

func TestQueryWorkloadVulnerabilitiesBackendErrorFailsTheCall(t *testing.T) {
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/workload/list") {
			_, _ = io.WriteString(w, `{"response":[{"cluster":"c","namespace":"n","kind":"deployment","name":"w"}],"total":{"value":1}}`)
			return
		}
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	defer closeFn()
	if _, err := s.queryWorkloadVulnerabilities(context.Background(), armo.Identity{CustomerGUID: "g", APIKey: "k"}, QueryWorkloadVulnInput{}); err == nil {
		t.Fatal("a failed CVE call must fail the page, not return a silently short one")
	}
}

func TestQueryWorkloadVulnerabilitiesCustomFieldsKeepName(t *testing.T) {
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/workload/list") {
			_, _ = io.WriteString(w, `{"response":[{"cluster":"c","namespace":"n","kind":"deployment","name":"w"}],"total":{"value":1}}`)
			return
		}
		_, _ = io.WriteString(w, `{"response":[{"name":"CVE-1","severity":"High","workloadsCount":9},{"name":"CVE-1","severity":"High"}],"total":{"value":2}}`)
	})
	defer closeFn()
	out, err := s.queryWorkloadVulnerabilities(context.Background(), armo.Identity{CustomerGUID: "g", APIKey: "k"},
		QueryWorkloadVulnInput{Fields: []string{"severity"}})
	if err != nil {
		t.Fatal(err)
	}
	if out.Count != 1 || out.Items[0]["name"] != "CVE-1" || out.Items[0]["severity"] != "High" {
		t.Errorf("custom fields must keep name and dedupe on it: %+v", out.Items)
	}
}

func TestQueryWorkloadVulnerabilitiesDefaultFieldsOmitAccountWideCount(t *testing.T) {
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/workload/list") {
			_, _ = io.WriteString(w, `{"response":[{"cluster":"c","namespace":"n","kind":"deployment","name":"w"}],"total":{"value":1}}`)
			return
		}
		_, _ = io.WriteString(w, `{"response":[{"name":"CVE-1","severity":"High","workloadsCount":9}],"total":{"value":1}}`)
	})
	defer closeFn()
	out, err := s.queryWorkloadVulnerabilities(context.Background(), armo.Identity{CustomerGUID: "g", APIKey: "k"}, QueryWorkloadVulnInput{})
	if err != nil {
		t.Fatal(err)
	}
	if _, has := out.Items[0]["workloadsCount"]; has {
		t.Errorf("workloadsCount is account-wide and must not be on a per-workload row: %+v", out.Items[0])
	}
}

// Unknown fields are judged across the whole fan-out: a field is missing only
// when no finding of any workload has it, and a workload with no findings says nothing.
func TestQueryWorkloadVulnerabilitiesReportsUnknownFields(t *testing.T) {
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.HasSuffix(r.URL.Path, "/workload/list") {
			_, _ = io.WriteString(w, `{"response":[
				{"cluster":"c","namespace":"n","kind":"deployment","name":"a"},
				{"cluster":"c","namespace":"n","kind":"deployment","name":"b"},
				{"cluster":"c","namespace":"n","kind":"deployment","name":"none"}],"total":{"value":3}}`)
			return
		}
		switch {
		case strings.Contains(string(b), `"workload":"a"`):
			_, _ = io.WriteString(w, `{"response":[{"name":"CVE-1","severity":"High"}],"total":{"value":1}}`)
		case strings.Contains(string(b), `"workload":"b"`):
			_, _ = io.WriteString(w, `{"response":[{"name":"CVE-2","fixVersion":"1.2"}],"total":{"value":1}}`)
		default:
			_, _ = io.WriteString(w, `{"response":[],"total":{"value":0}}`)
		}
	})
	defer closeFn()
	ident := armo.Identity{CustomerGUID: "g", APIKey: "k"}

	_, err := s.queryWorkloadVulnerabilities(context.Background(), ident, QueryWorkloadVulnInput{Fields: []string{"nosuchfield"}})
	if err == nil || !strings.Contains(err.Error(), "nosuchfield") || !strings.Contains(err.Error(), "name") {
		t.Errorf("all fields unknown: err = %v", err)
	}

	out, err := s.queryWorkloadVulnerabilities(context.Background(), ident, QueryWorkloadVulnInput{Fields: []string{"fixVersion", "nosuchfield"}})
	if err != nil {
		t.Fatal(err)
	}
	if out.Count != 2 || !strings.Contains(out.Note, "not present on any returned record: nosuchfield;") {
		t.Errorf("count = %d, note = %q", out.Count, out.Note)
	}

	// fixVersion exists on one workload only: a real field, not reported.
	out, err = s.queryWorkloadVulnerabilities(context.Background(), ident, QueryWorkloadVulnInput{Fields: []string{"fixVersion"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.Note, "not present") {
		t.Errorf("note = %q", out.Note)
	}
}

func TestQueryWorkloadVulnerabilitiesSummarizesByDefault(t *testing.T) {
	var mu sync.Mutex
	var cveBody map[string]any
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(b, &body)
		if strings.HasSuffix(r.URL.Path, "/workload/list") {
			// criticalCount counts findings; severityStats lists the distinct CVEs.
			_, _ = io.WriteString(w, `{"response":[{"cluster":"c","namespace":"n","kind":"deployment","name":"web","criticalCount":9,
				"severityStats":{"Critical":["CVE-1","CVE-2"],"High":["CVE-3"],"Low":[]}}],"total":{"value":40}}`)
			return
		}
		mu.Lock()
		cveBody = body
		mu.Unlock()
		// Seven distinct CVEs, the first one in two packages.
		_, _ = io.WriteString(w, `{"response":[{"name":"CVE-1","severity":"Critical"},{"name":"CVE-1","severity":"Critical"},
			{"name":"CVE-2","severity":"Critical"},{"name":"CVE-3","severity":"High"},{"name":"CVE-4"},{"name":"CVE-5"},{"name":"CVE-6"},{"name":"CVE-7"}],"total":{"value":250}}`)
	})
	defer closeFn()
	out, err := s.queryWorkloadVulnerabilities(context.Background(), armo.Identity{CustomerGUID: "g", APIKey: "k"}, QueryWorkloadVulnInput{Severity: "critical"})
	if err != nil {
		t.Fatal(err)
	}
	// A summary reads few findings per workload, worst first.
	if cveBody["pageSize"] != float64(workloadVulnsTopFindings) || cveBody["orderBy"] != workloadVulnsWorstFirst {
		t.Errorf("cve request = size %v, order %v", cveBody["pageSize"], cveBody["orderBy"])
	}
	if out.Total != 40 || out.Count != 1 || len(out.Items) != 1 {
		t.Fatalf("meta = %+v", out)
	}
	row := out.Items[0]
	if row["workload"] != "web" || row["matching_findings"] != 250 {
		t.Errorf("row = %+v", row)
	}
	counts := row["cves_by_severity"].(map[string]int)
	if counts["Critical"] != 2 || counts["High"] != 1 || len(counts) != 2 {
		t.Errorf("counts = %v", counts)
	}
	top := row["top_cves"].([]map[string]any)
	if len(top) != workloadVulnsTopCVEs || top[0]["name"] != "CVE-1" || top[1]["name"] != "CVE-2" {
		t.Errorf("top = %v", top)
	}
	if _, short := row["top_cves_note"]; short {
		t.Errorf("a full top list needs no note: %v", row)
	}
	if _, repeated := top[0]["workload"]; repeated {
		t.Errorf("a top CVE should not repeat the workload columns: %v", top[0])
	}
	if !strings.Contains(out.Note, "all_cves") {
		t.Errorf("note = %q", out.Note)
	}
}

func TestQueryWorkloadVulnerabilitiesAllCVEsFitsTheBudget(t *testing.T) {
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/workload/list") {
			_, _ = io.WriteString(w, `{"response":[{"cluster":"c","namespace":"n","kind":"deployment","name":"big"}],"total":{"value":1}}`)
			return
		}
		var rows []string
		for i := 0; i < 60; i++ {
			rows = append(rows, `{"name":"CVE-`+strings.Repeat("9", 100)+strconv.Itoa(i)+`"}`)
		}
		_, _ = io.WriteString(w, `{"response":[`+strings.Join(rows, ",")+`],"total":{"value":60}}`)
	})
	defer closeFn()
	s.MaxResponseBytes = 4 * 1024
	out, err := s.queryWorkloadVulnerabilities(context.Background(), armo.Identity{CustomerGUID: "g", APIKey: "k"}, QueryWorkloadVulnInput{AllCVEs: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.Count >= 60 || out.Count != len(out.Items) {
		t.Fatalf("count = %d, items = %d", out.Count, len(out.Items))
	}
	// page_size counts workloads in this tool: the advice must not offer one in rows.
	if !strings.Contains(out.Note, "size limit") || !strings.Contains(out.Note, "set workload") || strings.Contains(out.Note, "or less") {
		t.Errorf("note = %q", out.Note)
	}
}

// One CVE in many packages fills the findings a summary reads: the row says
// that top_cves is short, so "1 listed" is not read as "1 matches".
func TestQueryWorkloadVulnerabilitiesFlagsAShortTopList(t *testing.T) {
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/workload/list") {
			_, _ = io.WriteString(w, `{"response":[{"cluster":"c","namespace":"n","kind":"deployment","name":"web",
				"severityStats":{"Critical":["CVE-1","CVE-2","CVE-3","CVE-4","CVE-5","CVE-6"]}}],"total":{"value":1}}`)
			return
		}
		rows := strings.TrimSuffix(strings.Repeat(`{"name":"CVE-1","severity":"Critical"},`, workloadVulnsTopFindings), ",")
		_, _ = io.WriteString(w, `{"response":[`+rows+`],"total":{"value":90}}`)
	})
	defer closeFn()
	out, err := s.queryWorkloadVulnerabilities(context.Background(), armo.Identity{CustomerGUID: "g", APIKey: "k"}, QueryWorkloadVulnInput{})
	if err != nil {
		t.Fatal(err)
	}
	row := out.Items[0]
	note, _ := row["top_cves_note"].(string)
	if len(row["top_cves"].([]map[string]any)) != 1 || !strings.Contains(note, "more CVEs match") {
		t.Errorf("row = %+v", row)
	}
}
