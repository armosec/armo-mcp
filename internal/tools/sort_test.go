package tools

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestSortOrderBy(t *testing.T) {
	cases := []struct {
		name string
		spec sortSpec
		in   string
		want string
	}{
		{"default", vulnSort, "", "severityScore:desc,epssInfo.epss:desc,id:asc"},
		{"key with its own direction", vulnSort, "name", "name:asc,id:asc"},
		{"reverse, any case, spaces", vulnSort, " Severity : ASC ", "severityScore:asc,epssInfo.epss:asc,id:asc"},
		{"risks by rank then resources", riskSort, "", "severity:desc,affectedResourcesCount:desc,securityRiskID:asc"},
		{"images by critical then high", imageSort, "", "criticalCount:desc,highCount:desc,digest:asc"},
		{"inventory has no tie field", inventorySort, "name:desc", "workloadName:desc,cluster:desc,namespace:desc,kind:desc"},
		{"posture default unchanged", postureSort, "", "failedResourcesCount:desc,id:asc"},
		{"incidents oldest first", incidentSort, "created:asc", "creationTimestamp:asc,guid:asc"},
		{"cloud accounts default", cloudAccountSort, "", "failedResources:desc,cloudAccountGUID:asc"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := c.spec.orderBy(c.in)
			if err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				t.Errorf("orderBy(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestSortOrderByErrors(t *testing.T) {
	for _, in := range []string{"bogus", "severity:up", ":desc", "severity:desc:asc", "severity:", ":"} {
		_, err := vulnSort.orderBy(in)
		if err == nil || !strings.Contains(err.Error(), "severity, epss, name") {
			t.Errorf("orderBy(%q) err = %v, want the list of keys", in, err)
		}
	}
}

// captureBody returns a test server that records the last request body and
// answers with resp.
func captureBody(t *testing.T, resp string) (*Server, *map[string]any, func()) {
	t.Helper()
	got := map[string]any{}
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = map[string]any{}
		_ = json.Unmarshal(b, &got)
		_, _ = io.WriteString(w, resp)
	})
	return s, &got, closeFn
}

func filterOf(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	fs, ok := body["innerFilters"].([]any)
	if !ok || len(fs) != 1 {
		t.Fatalf("innerFilters = %v", body["innerFilters"])
	}
	return fs[0].(map[string]any)
}

func TestQueryRisksFiltersAndSort(t *testing.T) {
	s, body, closeFn := captureBody(t, `{"response":[{"securityRiskID":"R_0037","severity":"Critical"}],"total":{"value":1}}`)
	defer closeFn()
	_, err := s.queryRisks(context.Background(), testIdent, QueryRisksInput{Severity: "critical", Category: "workloads", Cluster: "prod", Namespace: "kube-system", Sort: "updated"})
	if err != nil {
		t.Fatal(err)
	}
	f := filterOf(t, *body)
	if f["severity"] != "Critical" || f["category"] != "workloads|equal&ignorecase" || f["cluster"] != "prod|equal&ignorecase" || f["namespace"] != "kube-system|equal&ignorecase" {
		t.Errorf("innerFilters = %v", f)
	}
	if (*body)["orderBy"] != "lastUpdated:desc,securityRiskID:asc" {
		t.Errorf("orderBy = %v", (*body)["orderBy"])
	}
}

func TestQueryImagesFiltersAndDefaultSort(t *testing.T) {
	s, body, closeFn := captureBody(t, `{"response":[{"repository":"x"}],"total":{"value":1}}`)
	defer closeFn()
	_, err := s.queryImages(context.Background(), testIdent, QueryImagesInput{Registry: "Quay.io", Cluster: "prod", Namespace: "a,b"})
	if err != nil {
		t.Fatal(err)
	}
	f := filterOf(t, *body)
	if f["registry"] != "Quay.io|equal&ignorecase" || f["cluster"] != "prod|equal&ignorecase" || f["namespace"] != "a|equal&ignorecase,b|equal&ignorecase" {
		t.Errorf("innerFilters = %v", f)
	}
	if (*body)["orderBy"] != "criticalCount:desc,highCount:desc,digest:asc" {
		t.Errorf("orderBy = %v", (*body)["orderBy"])
	}
}

func TestListInventoryFilters(t *testing.T) {
	s, body, closeFn := captureBody(t, `{"response":[{"workloadName":"x"}],"total":{"value":1}}`)
	defer closeFn()
	_, err := s.listInventory(context.Background(), testIdent, ListInventoryInput{
		Kind: "deployment", Cluster: "prod", Namespace: "ns", Provider: "AWS",
		Status: "Completed", RiskFactor: "internet FACING, secret access",
	})
	if err != nil {
		t.Fatal(err)
	}
	f := filterOf(t, *body)
	// riskFactors is an array, where the ignorecase flag is a backend 500: it must be the exact text.
	want := map[string]any{
		"kind": "deployment|equal&ignorecase", "cluster": "prod|equal&ignorecase", "namespace": "ns|equal&ignorecase",
		"provider": "AWS|equal&ignorecase", "status": "completed", "riskFactors": "Internet facing,Secret access",
	}
	for k, v := range want {
		if f[k] != v {
			t.Errorf("%s = %v, want %v", k, f[k], v)
		}
	}
	if (*body)["orderBy"] != "cluster:asc,namespace:asc,workloadName:asc,kind:asc" {
		t.Errorf("orderBy = %v", (*body)["orderBy"])
	}
}

func TestListInventoryRejectsBadInput(t *testing.T) {
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("no backend call for invalid input")
	})
	defer closeFn()
	for _, in := range []ListInventoryInput{{RiskFactor: "exposed"}, {Status: "done"}, {Sort: "created"}, {Cluster: "a|like"}} {
		if _, err := s.listInventory(context.Background(), testIdent, in); err == nil {
			t.Errorf("%+v: want an error", in)
		}
	}
}

func TestQueryAttackChainsFilters(t *testing.T) {
	s, body, closeFn := captureBody(t, `{"response":{"attackChains":[{"name":"x"}]},"total":{"value":1}}`)
	defer closeFn()
	_, err := s.queryAttackChains(context.Background(), testIdent, QueryAttackChainsInput{Cluster: "prod", Namespace: "coder"})
	if err != nil {
		t.Fatal(err)
	}
	f := filterOf(t, *body)
	if f["clusterName"] != "prod|equal&ignorecase" || f["namespace"] != "coder|equal&ignorecase" {
		t.Errorf("innerFilters = %v", f)
	}
	// Any orderBy is a backend 500 on /attackchains.
	if _, has := (*body)["orderBy"]; has {
		t.Errorf("orderBy must not be sent: %v", *body)
	}
}

func TestQueryCloudComplianceFramework(t *testing.T) {
	s, body, closeFn := captureBody(t, `{"response":[{"name":"cis_1.5"}],"total":{"value":1}}`)
	defer closeFn()
	_, err := s.queryCloudCompliance(context.Background(), testIdent, QueryCloudComplianceInput{Framework: "CIS_1.5"})
	if err != nil {
		t.Fatal(err)
	}
	// "name" as a filter is a backend 500; frameworkName works.
	if f := filterOf(t, *body); f["frameworkName"] != "CIS_1.5|equal&ignorecase" || len(f) != 1 {
		t.Errorf("innerFilters = %v", f)
	}
	if _, has := (*body)["orderBy"]; has {
		t.Errorf("orderBy must not be sent: %v", *body)
	}
}

func TestDefaultSortsSent(t *testing.T) {
	s, body, closeFn := captureBody(t, `{"response":[],"total":{"value":0}}`)
	defer closeFn()
	ctx := context.Background()
	if _, err := s.queryVulnerabilities(ctx, testIdent, QueryVulnInput{}); err != nil {
		t.Fatal(err)
	}
	if (*body)["orderBy"] != "severityScore:desc,epssInfo.epss:desc,id:asc" {
		t.Errorf("vulnerabilities orderBy = %v", (*body)["orderBy"])
	}
	if _, err := s.listCloudAccounts(ctx, testIdent, ListCloudAccountsInput{Sort: "critical"}); err != nil {
		t.Fatal(err)
	}
	if (*body)["orderBy"] != "criticalSeverityResources:desc,highSeverityResources:desc,cloudAccountGUID:asc" {
		t.Errorf("cloud accounts orderBy = %v", (*body)["orderBy"])
	}
	if _, err := s.queryPosture(ctx, testIdent, QueryPostureInput{Sort: "name"}); err != nil {
		t.Fatal(err)
	}
	if (*body)["orderBy"] != "name:asc,id:asc" {
		t.Errorf("posture orderBy = %v", (*body)["orderBy"])
	}
}

func TestScopeNameHintOnEmptyResult(t *testing.T) {
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "innerFilters") {
			_, _ = io.WriteString(w, `{"response":[],"total":{"value":0}}`)
			return
		}
		// The account has risks, just none in that cluster.
		_, _ = io.WriteString(w, `{"response":[{"securityRiskID":"R_1"}],"total":{"value":1}}`)
	})
	defer closeFn()
	out, err := s.queryRisks(context.Background(), testIdent, QueryRisksInput{Cluster: "no-such-cluster"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Note, "list_inventory") {
		t.Errorf("note = %q, want a pointer to list_inventory", out.Note)
	}
}
