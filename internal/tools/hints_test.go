package tools

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// hintBackend answers a filtered request with no rows and an unfiltered one with `all` total.
func hintBackend(all int, calls *[]map[string]any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(b, &body)
		*calls = append(*calls, body)
		if len(*calls) == 1 {
			_, _ = io.WriteString(w, `{"response":[],"total":{"value":0}}`)
			return
		}
		_, _ = io.WriteString(w, `{"response":[{"name":"x"}],"total":{"value":`+strings.TrimSpace(jsonInt(all))+`}}`)
	}
}

func jsonInt(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestZeroResultsWithFiltersSaysWhatExistsWithoutThem(t *testing.T) {
	var calls []map[string]any
	s, closeFn := newTestServer(t, hintBackend(500, &calls))
	defer closeFn()
	out, err := s.queryVulnerabilities(context.Background(), testIdent, QueryVulnInput{Cluster: "nope"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Note, "500 items exist without them") {
		t.Errorf("note = %q", out.Note)
	}
	// The third call is the name lookup for the cluster the caller gave (names_test.go).
	if len(calls) != 3 || calls[1]["innerFilters"] != nil || calls[1]["pageSize"] != float64(1) {
		t.Errorf("want one unfiltered call of one row and one name lookup, calls = %v", calls)
	}
}

func TestZeroResultsOnAnEmptyAccount(t *testing.T) {
	var calls []map[string]any
	s, closeFn := newTestServer(t, hintBackend(0, &calls))
	defer closeFn()
	out, err := s.queryRisks(context.Background(), testIdent, QueryRisksInput{Severity: "high"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Note, "no data of this kind") {
		t.Errorf("note = %q", out.Note)
	}
}

// The posture hint keeps the latest-scan scope: "without filters" must not count history.
func TestPostureHintKeepsLatestScanScope(t *testing.T) {
	var calls []map[string]any
	s, closeFn := newTestServer(t, hintBackend(120, &calls))
	defer closeFn()
	out, err := s.queryPosture(context.Background(), testIdent, QueryPostureInput{Framework: "nope"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Note, "120 items exist") {
		t.Errorf("note = %q", out.Note)
	}
	f := calls[1]["innerFilters"].([]any)[0].(map[string]any)
	if len(f) != 1 || f["isLastScan"] != "1" {
		t.Errorf("unfiltered posture call filter = %v", f)
	}
}

func TestNoFiltersAndNoRowsNeedsNoHintAndNoExtraCall(t *testing.T) {
	n := 0
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		n++
		_, _ = io.WriteString(w, `{"response":[],"total":{"value":0}}`)
	})
	defer closeFn()
	out, err := s.queryImages(context.Background(), testIdent, QueryImagesInput{})
	if err != nil {
		t.Fatal(err)
	}
	if out.Note != "" || n != 1 {
		t.Errorf("note = %q, backend calls = %d", out.Note, n)
	}
}

func TestPagePastTheEndSaysSo(t *testing.T) {
	n := 0
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		n++
		_, _ = io.WriteString(w, `{"response":[],"total":{"value":51}}`)
	})
	defer closeFn()
	out, err := s.queryVulnerabilities(context.Background(), testIdent, QueryVulnInput{Severity: "high", Page: 9, PageSize: 25})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Note, "page 9 is past the end: 51 items match and the last page is 3") || n != 1 {
		t.Errorf("note = %q, backend calls = %d", out.Note, n)
	}
}

func TestAttackChainsUseASmallPage(t *testing.T) {
	var sizes []float64
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(b, &body)
		sizes = append(sizes, body["pageSize"].(float64))
		_, _ = io.WriteString(w, `{"response":{"attackChains":[{"name":"a"}]},"total":{"value":1}}`)
	})
	defer closeFn()
	for _, size := range []int{0, 100} {
		if _, err := s.queryAttackChains(context.Background(), testIdent, QueryAttackChainsInput{PageSize: size}); err != nil {
			t.Fatal(err)
		}
	}
	if len(sizes) != 2 || sizes[0] != 10 || sizes[1] != 25 {
		t.Errorf("page sizes sent = %v, want [10 25]", sizes)
	}
}

// "|" starts a backend match operator, and an unknown one is a backend 500
// that counts against the shared circuit breaker. It never leaves the server.
func TestNameWithOperatorIsRejectedBeforeTheBackend(t *testing.T) {
	n := 0
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) { n++ })
	defer closeFn()
	ctx := context.Background()
	for name, run := range map[string]func() error{
		"vulnerabilities": func() error {
			_, err := s.queryVulnerabilities(ctx, testIdent, QueryVulnInput{Cluster: "x|like"})
			return err
		},
		"workload vulnerabilities": func() error {
			_, err := s.queryWorkloadVulnerabilities(ctx, testIdent, QueryWorkloadVulnInput{Namespace: "x|like"})
			return err
		},
		"posture": func() error {
			_, err := s.queryPosture(ctx, testIdent, QueryPostureInput{Framework: "x|like"})
			return err
		},
		"cloud posture": func() error {
			_, err := s.queryCloudPosture(ctx, testIdent, QueryCloudPostureInput{Framework: "x|like", ReportGUID: "r1"})
			return err
		},
	} {
		if err := run(); err == nil || !strings.Contains(err.Error(), `must not contain "|"`) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if n != 0 {
		t.Errorf("backend calls = %d, want 0", n)
	}
}
