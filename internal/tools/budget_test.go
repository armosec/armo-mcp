package tools

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/armosec/armo-mcp/internal/armo"
	"github.com/armosec/armo-mcp/internal/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func budgetItems(n, size int) []map[string]any {
	items := make([]map[string]any, n)
	for i := range items {
		items[i] = map[string]any{"i": i, "pad": strings.Repeat("x", size)}
	}
	return items
}

func TestFitBudgetLeavesSmallResultsAlone(t *testing.T) {
	in := QueryResult{Total: 3, Count: 3, Items: budgetItems(3, 100), Note: "n"}
	out, err := fitBudget(in, 0)
	if err != nil || out.Count != 3 || len(out.Items) != 3 || out.Note != "n" {
		t.Errorf("out = %+v, err = %v", out, err)
	}
}

func TestFitBudgetDropsTrailingItems(t *testing.T) {
	in := QueryResult{Total: 500, Page: 1, PageSize: 100, Count: 100, Items: budgetItems(100, 1000), Note: "earlier note"}
	out, err := fitBudget(in, 10*1024)
	if err != nil {
		t.Fatal(err)
	}
	// About 1 KB per item and 1 KB kept back: 9 fit in 10 KB.
	if out.Count != 9 || len(out.Items) != 9 || out.Items[8]["i"] != 8 {
		t.Fatalf("kept %d items", len(out.Items))
	}
	if out.Total != 500 || out.PageSize != 100 {
		t.Errorf("total and page size must stay: %+v", out)
	}
	for _, want := range []string{"first 9 of the 100 items", "page_size 9 or less and keep paging", "10 KB", "earlier note"} {
		if !strings.Contains(out.Note, want) {
			t.Errorf("note %q does not mention %q", out.Note, want)
		}
	}
}

func TestFitBudgetRejectsOneOversizedItem(t *testing.T) {
	_, err := fitBudget(QueryResult{Count: 2, Items: budgetItems(2, 20*1024)}, 10*1024)
	if err == nil || !strings.Contains(err.Error(), "specific fields") {
		t.Errorf("err = %v", err)
	}
}

// Every tool goes through call, so one test there covers all of them.
func TestCallAppliesTheBudget(t *testing.T) {
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"response":[{"name":"CVE-1","severity":"`+strings.Repeat("x", 3000)+`"},{"name":"CVE-2","severity":"`+strings.Repeat("y", 3000)+`"}],"total":{"value":2}}`)
	})
	defer closeFn()
	s.Auth = auth.StaticAuthenticator{ID: armo.Identity{CustomerGUID: "t1", APIKey: "k"}}
	s.MaxResponseBytes = 5 * 1024
	_, out, err := s.QueryVulnerabilities(context.Background(), &mcp.CallToolRequest{}, QueryVulnInput{})
	if err != nil {
		t.Fatal(err)
	}
	if out.Count != 1 || !strings.Contains(out.Note, "first 1 of the 2 items") {
		t.Errorf("out = %+v", out)
	}
}

// On a later page a smaller page_size moves the page borders: the note must
// name the first missing item, not suggest the same page number.
func TestFitBudgetNamesTheFirstMissingItemOnALaterPage(t *testing.T) {
	in := QueryResult{Total: 500, Page: 3, PageSize: 100, Count: 100, Items: budgetItems(100, 1000)}
	out, err := fitBudget(in, 10*1024)
	if err != nil {
		t.Fatal(err)
	}
	// Page 3 of 100 starts at item 201; 9 fit, so 210 is the first one missing.
	if out.Count != 9 || !strings.Contains(out.Note, "item 210 of the full result") || strings.Contains(out.Note, "keep paging") {
		t.Errorf("count %d, note %q", out.Count, out.Note)
	}
}
