package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

// namesBackend answers every filtered list with no rows, the unfiltered one with
// 9 rows, and a uniqueValues call with unique (a JSON body, or a status code).
func namesBackend(unique func(path string, body map[string]any) (int, string), lookups *[]map[string]any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(b, &body)
		if strings.Contains(r.URL.Path, "/uniqueValues/") {
			body["path"] = r.URL.Path
			*lookups = append(*lookups, body)
			code, out := unique(r.URL.Path, body)
			w.WriteHeader(code)
			_, _ = io.WriteString(w, out)
			return
		}
		if filters, _ := body["innerFilters"].([]any); len(filters) > 0 {
			if f, _ := filters[0].(map[string]any); len(f) > 1 || f["isLastScan"] == nil {
				_, _ = io.WriteString(w, `{"response":[],"total":{"value":0}}`)
				return
			}
		}
		_, _ = io.WriteString(w, `{"response":[{"name":"x"}],"total":{"value":9}}`)
	}
}

func uniqueOf(values ...string) func(string, map[string]any) (int, string) {
	return func(_ string, body map[string]any) (int, string) {
		var field string
		for k := range body["fields"].(map[string]any) {
			field = k
		}
		b, _ := json.Marshal(map[string]any{"fields": map[string][]string{field: values}})
		return http.StatusOK, string(b)
	}
}

func TestUnknownNameListsTheNamesTheAccountHas(t *testing.T) {
	var lookups []map[string]any
	s, closeFn := newTestServer(t, namesBackend(uniqueOf("prod-eu", "staging"), &lookups))
	defer closeFn()
	out, err := s.queryVulnerabilities(context.Background(), testIdent, QueryVulnInput{Cluster: "Prod-EU, prod-us"})
	if err != nil {
		t.Fatal(err)
	}
	want := `This account has no cluster named "prod-us"; its cluster values are: prod-eu, staging`
	if !strings.Contains(out.Note, want) {
		t.Errorf("note = %q, want it to contain %q", out.Note, want)
	}
	// A name that only differs in letter case exists: it is not reported.
	if strings.Contains(out.Note, `"Prod-EU"`) {
		t.Errorf("note reports a name the account has: %q", out.Note)
	}
	// One lookup, for the one name parameter the caller set.
	if len(lookups) != 1 || lookups[0]["path"] != "/api/v1/uniqueValues/vulnerability_v2/workload" {
		t.Errorf("lookups = %v", lookups)
	}
}

func TestKnownNamesAddNothingToTheNote(t *testing.T) {
	var lookups []map[string]any
	s, closeFn := newTestServer(t, namesBackend(uniqueOf("prod-eu", "kube-system"), &lookups))
	defer closeFn()
	out, err := s.queryVulnerabilities(context.Background(), testIdent, QueryVulnInput{Cluster: "PROD-EU", Namespace: "kube-system", Severity: "low"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.Note, "This account has no") || !strings.Contains(out.Note, "9 items exist without them") {
		t.Errorf("note = %q", out.Note)
	}
	if len(lookups) != 2 {
		t.Errorf("want one lookup per name parameter, got %v", lookups)
	}
}

// A failed lookup (the route is not allowed yet, or the backend is down) and a
// list that may be cut short both leave the plain note.
func TestNameLookupThatCannotAnswerSaysNothing(t *testing.T) {
	full := make([]string, 100)
	for i := range full {
		full[i] = fmt.Sprintf("ns-%d", i)
	}
	for name, unique := range map[string]func(string, map[string]any) (int, string){
		"forbidden":  func(string, map[string]any) (int, string) { return http.StatusForbidden, `{}` },
		"full page":  uniqueOf(full...),
		"no values":  uniqueOf(),
		"other body": func(string, map[string]any) (int, string) { return http.StatusOK, `{"response":[]}` },
	} {
		t.Run(name, func(t *testing.T) {
			var lookups []map[string]any
			s, closeFn := newTestServer(t, namesBackend(unique, &lookups))
			defer closeFn()
			out, err := s.queryVulnerabilities(context.Background(), testIdent, QueryVulnInput{Namespace: "nope"})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.Note, "This account has no") || !strings.Contains(out.Note, "9 items exist without them") {
				t.Errorf("note = %q", out.Note)
			}
		})
	}
}

func TestPostureFrameworkLookupKeepsTheLatestScanScope(t *testing.T) {
	var lookups []map[string]any
	s, closeFn := newTestServer(t, namesBackend(uniqueOf("NSA", "MITRE"), &lookups))
	defer closeFn()
	out, err := s.queryPosture(context.Background(), testIdent, QueryPostureInput{Framework: "nsaa"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Note, `no framework named "nsaa"; its framework values are: NSA, MITRE`) {
		t.Errorf("note = %q", out.Note)
	}
	if len(lookups) != 1 || lookups[0]["path"] != "/api/v1/uniqueValues/posture/controls" {
		t.Fatalf("lookups = %v", lookups)
	}
	f, _ := json.Marshal(lookups[0]["innerFilters"])
	if string(f) != `[{"isLastScan":"1"}]` {
		t.Errorf("lookup filters = %s", f)
	}
}

func TestLongNameListIsCut(t *testing.T) {
	many := make([]string, 40)
	for i := range many {
		many[i] = fmt.Sprintf("ns-%d", i)
	}
	var lookups []map[string]any
	s, closeFn := newTestServer(t, namesBackend(uniqueOf(many...), &lookups))
	defer closeFn()
	out, err := s.queryVulnerabilities(context.Background(), testIdent, QueryVulnInput{Namespace: "nope"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Note, "ns-29 and 10 more") || strings.Contains(out.Note, "ns-30") {
		t.Errorf("note = %q", out.Note)
	}
}

// kind cannot be listed or checked (any Kubernetes kind is valid), so a miss
// gets example kinds and costs no lookup.
func TestKindMissGetsExampleKindsWithoutALookup(t *testing.T) {
	var lookups []map[string]any
	s, closeFn := newTestServer(t, namesBackend(uniqueOf("prod-eu"), &lookups))
	defer closeFn()
	out, err := s.queryVulnerabilities(context.Background(), testIdent, QueryVulnInput{Kind: "deployement"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Note, "kind takes a Kubernetes workload kind, for example Deployment") {
		t.Errorf("note = %q", out.Note)
	}
	if strings.Contains(out.Note, "This account has no kind") || len(lookups) != 0 {
		t.Errorf("a kind must not be called unknown or looked up: note = %q, lookups = %v", out.Note, lookups)
	}
	// No kind given: no hint.
	out, err = s.queryVulnerabilities(context.Background(), testIdent, QueryVulnInput{Severity: "low"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.Note, "kind takes") {
		t.Errorf("note = %q", out.Note)
	}
}

// The backend has no list of cloud framework names, so a miss points to the
// tool that returns them.
func TestCloudFrameworkMissPointsToTheFrameworkList(t *testing.T) {
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		switch {
		case strings.HasSuffix(r.URL.Path, "/cloudposture/accounts"):
			_, _ = io.WriteString(w, `{"response":[{"cloudAccountGUID":"a1","reportGUID":"r1"}],"total":{"value":1}}`)
		case strings.Contains(string(b), "frameworkName"):
			_, _ = io.WriteString(w, `{"response":[],"total":{"value":0}}`)
		default:
			_, _ = io.WriteString(w, `{"response":[{"cloudControlName":"x"}],"total":{"value":9}}`)
		}
	})
	defer closeFn()
	out, err := s.queryCloudPosture(context.Background(), testIdent, QueryCloudPostureInput{Framework: "cis_9"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Note, "9 items exist without them") || !strings.Contains(out.Note, "query_cloud_compliance lists the cloud framework names") {
		t.Errorf("note = %q", out.Note)
	}
}
