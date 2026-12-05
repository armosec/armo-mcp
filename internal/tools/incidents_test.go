package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/armosec/armo-mcp/internal/armo"
)

func TestQueryIncidentsSeverityFilter(t *testing.T) {
	var gotBody map[string]any
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotBody)
		_, _ = io.WriteString(w, `{"response":[{"name":"inc-1","kind":{"Group":"","Kind":"","Version":""},"signature":{"first_seen":"0001-01-01T00:00:00Z"},"incidentSeverity":"High","workloadName":"api","clusterName":"prod","secret":"x","status":"Open","attributes":{"incidentStatus":"completed","noise":"drop-me"}}],"total":{"value":2}}`)
	})
	defer closeFn()

	out, err := s.queryIncidents(context.Background(), armo.Identity{CustomerGUID: "g", APIKey: "k"}, QueryIncidentsInput{Severity: "High", Page: 1})
	if err != nil {
		t.Fatal(err)
	}
	// Verified against live cadashboardbe: /runtime/incidents filters on "incidentSeverity"
	// via innerFilters (a flat "severity" key is silently ignored).
	filters, ok := gotBody["innerFilters"].([]any)
	if !ok || len(filters) != 1 {
		t.Fatalf("expected one innerFilters entry, body = %v", gotBody)
	}
	if filters[0].(map[string]any)["incidentSeverity"] != "High" {
		t.Errorf("expected innerFilters incidentSeverity=High, got %v", gotBody["innerFilters"])
	}
	if _, hasFlat := gotBody["severity"]; hasFlat {
		t.Errorf("incidents must not send a flat severity key, body = %v", gotBody)
	}
	if out.Items[0]["name"] != "inc-1" {
		t.Errorf("out = %+v", out)
	}
	if _, dropped := out.Items[0]["secret"]; dropped {
		t.Errorf("summary should drop unlisted 'secret' field")
	}
	// kind and signature hold only empty values on live data; severity and the workload are shown.
	for _, f := range []string{"kind", "signature"} {
		if _, there := out.Items[0][f]; there {
			t.Errorf("summary should not carry %q, got %+v", f, out.Items[0])
		}
	}
	if out.Items[0]["incidentSeverity"] != "High" || out.Items[0]["workloadName"] != "api" {
		t.Errorf("summary misses severity or workload: %+v", out.Items[0])
	}
	// The summary shows the triage status, not the internal processing state.
	if out.Items[0]["status"] != "Open" {
		t.Errorf("status = %v, want Open", out.Items[0]["status"])
	}
	if _, has := out.Items[0]["attributes"]; has {
		t.Errorf("summary must not carry attributes.incidentStatus: %v", out.Items[0])
	}
}

func TestQueryIncidentsFiltersAndWindow(t *testing.T) {
	var gotBody map[string]any
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotBody)
		_, _ = io.WriteString(w, `{"response":[{"guid":"i1","status":"Open","incidentCategory":"Malware","creationTimestamp":"2026-12-05T08:00:00Z"}],"total":{"value":1}}`)
	})
	defer closeFn()
	s.Now = func() time.Time { return time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC) }

	out, err := s.queryIncidents(context.Background(), armo.Identity{CustomerGUID: "g", APIKey: "k"}, QueryIncidentsInput{
		Status: "open,investigating", Cluster: " prod-eu ", Namespace: "default", Category: "Malware,Defense Evasion", Last: "24h",
	})
	if err != nil {
		t.Fatal(err)
	}
	f := gotBody["innerFilters"].([]any)[0].(map[string]any)
	want := map[string]any{"status": "Open,Investigating", "clusterName": "prod-eu", "workloadNamespace": "default", "incidentCategory": "Malware,Defense Evasion"}
	for k, v := range want {
		if f[k] != v {
			t.Errorf("innerFilters[%s] = %v, want %v (all: %v)", k, f[k], v, f)
		}
	}
	// No ignorecase flag: MongoDB drops it on an exact match.
	if strings.Contains(fmt.Sprint(f), "ignorecase") {
		t.Errorf("incidents must not send the ignorecase flag: %v", f)
	}
	if gotBody["since"] != "2026-12-04T12:00:00Z" || gotBody["until"] != "2026-12-05T12:00:00Z" {
		t.Errorf("since/until = %v / %v", gotBody["since"], gotBody["until"])
	}
	// Fractional seconds survive into the request.
	if _, err := s.queryIncidents(context.Background(), armo.Identity{CustomerGUID: "g", APIKey: "k"}, QueryIncidentsInput{Since: "2026-12-01T00:00:00.5Z", Until: "2026-12-01"}); err != nil {
		t.Fatal(err)
	}
	if gotBody["since"] != "2026-12-01T00:00:00.5Z" || gotBody["until"] != "2026-12-01T23:59:59.999999999Z" {
		t.Errorf("since/until = %v / %v", gotBody["since"], gotBody["until"])
	}
	// A window the caller chose carries no default note.
	if out.Note != "" || out.Items[0]["incidentCategory"] != "Malware" || out.Items[0]["creationTimestamp"] == nil {
		t.Errorf("out = %+v", out)
	}
}

func TestQueryIncidentsDefaultWindowNote(t *testing.T) {
	var gotBody map[string]any
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotBody)
		_, _ = io.WriteString(w, `{"response":[{"guid":"i1"}],"total":{"value":1}}`)
	})
	defer closeFn()
	s.Now = func() time.Time { return time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC) }

	out, err := s.queryIncidents(context.Background(), armo.Identity{CustomerGUID: "g", APIKey: "k"}, QueryIncidentsInput{})
	if err != nil {
		t.Fatal(err)
	}
	if gotBody["since"] != "2026-11-28T12:00:00Z" {
		t.Errorf("since = %v, want 7 days back", gotBody["since"])
	}
	if _, has := gotBody["innerFilters"]; has {
		t.Errorf("no caller filters, so no innerFilters: %v", gotBody)
	}
	if !strings.Contains(out.Note, "last 7 days") || !strings.Contains(out.Note, "2026-11-28T12:00:00Z") {
		t.Errorf("note = %q", out.Note)
	}
}

func TestQueryIncidentsRejectsBadInput(t *testing.T) {
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("no backend call for invalid input")
	})
	defer closeFn()
	for _, in := range []QueryIncidentsInput{
		{Status: "completed"},
		{Cluster: "prod|regex"},
		{Last: "7d", Since: "2026-12-01"},
		{Last: "week"},
	} {
		if _, err := s.queryIncidents(context.Background(), armo.Identity{CustomerGUID: "g", APIKey: "k"}, in); err == nil {
			t.Errorf("%+v: want an error", in)
		}
	}
}
