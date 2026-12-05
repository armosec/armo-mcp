package tools

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/armosec/armo-mcp/internal/armo"
)

func TestQueryPostureFramework(t *testing.T) {
	var gotPath string
	var gotBody map[string]any
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotBody)
		_, _ = io.WriteString(w, `{"response":[{"name":"C-0016","severity":"High","status":"failed","scoreFactor":9,"noise":1}],"total":{"value":3}}`)
	})
	defer closeFn()

	out, err := s.queryPosture(context.Background(), armo.Identity{CustomerGUID: "g", APIKey: "k"}, QueryPostureInput{Framework: "cis-v1.10.0", Page: 1})
	if err != nil {
		t.Fatal(err)
	}
	if gotPath[len(gotPath)-len("/posture/controls"):] != "/posture/controls" {
		t.Errorf("path = %q", gotPath)
	}
	filters := gotBody["innerFilters"].([]any)
	// Always the latest scan only, and the framework name in any letter case.
	if f := filters[0].(map[string]any); len(filters) != 1 || f["frameworkName"] != "cis-v1.10.0|equal&ignorecase" || f["isLastScan"] != "1" {
		t.Errorf("innerFilters = %v", gotBody["innerFilters"])
	}
	if out.Total != 3 || out.Items[0]["name"] != "C-0016" {
		t.Errorf("out = %+v", out)
	}
	if _, dropped := out.Items[0]["noise"]; dropped == true {
		t.Errorf("summary should drop noise field")
	}
}

func TestQueryPostureStatusAndOrder(t *testing.T) {
	var gotBody map[string]any
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotBody)
		_, _ = io.WriteString(w, `{"response":[{"name":"C-0016","id":"C-0016","status":3,"statusText":"failed","subStatusText":"","failedResourcesCount":4}],"total":{"value":1}}`)
	})
	defer closeFn()

	out, err := s.queryPosture(context.Background(), armo.Identity{CustomerGUID: "g", APIKey: "k"}, QueryPostureInput{Status: "Failed,SKIPPED"})
	if err != nil {
		t.Fatal(err)
	}
	f := gotBody["innerFilters"].([]any)[0].(map[string]any)
	// statusText holds the word in lower case; status holds a number.
	if f["statusText"] != "failed,skipped" || f["isLastScan"] != "1" {
		t.Errorf("innerFilters = %v", f)
	}
	if gotBody["orderBy"] != "failedResourcesCount:desc,id:asc" {
		t.Errorf("orderBy = %v", gotBody["orderBy"])
	}
	// The summary shows the status as a word, not the number.
	if out.Items[0]["statusText"] != "failed" {
		t.Errorf("summary = %v", out.Items[0])
	}
	if _, has := out.Items[0]["status"]; has {
		t.Errorf("summary must not carry the numeric status: %v", out.Items[0])
	}
}

func TestQueryPostureRejectsUnknownStatus(t *testing.T) {
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("no backend call for an invalid status")
	})
	defer closeFn()
	_, err := s.queryPosture(context.Background(), armo.Identity{CustomerGUID: "g", APIKey: "k"}, QueryPostureInput{Status: "excluded"})
	if err == nil || !strings.Contains(err.Error(), "failed, passed, skipped, error") {
		t.Errorf("err = %v", err)
	}
}
