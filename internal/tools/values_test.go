package tools

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/armosec/armo-mcp/internal/armo"
)

var testIdent = armo.Identity{CustomerGUID: "g", APIKey: "k"}

// sentFilter runs one tool call against a fake backend and returns the first
// innerFilters entry the backend received.
func sentFilter(t *testing.T, run func(s *Server) error) map[string]any {
	t.Helper()
	var body map[string]any
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if body == nil {
			// Only the first request: an empty page triggers a second, unfiltered one for the hint.
			_ = json.Unmarshal(b, &body)
		}
		_, _ = io.WriteString(w, `{"response":[],"total":{"value":0}}`)
	})
	defer closeFn()
	if err := run(s); err != nil {
		t.Fatalf("err: %v", err)
	}
	filters, ok := body["innerFilters"].([]any)
	if !ok || len(filters) != 1 {
		t.Fatalf("want one innerFilters entry, body = %v", body)
	}
	return filters[0].(map[string]any)
}

// The backend matches values exactly and case-sensitively, with a different
// casing per endpoint. Whatever casing the caller uses, the backend must get its own.
func TestEnumFiltersAreSentInBackendCasing(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name  string
		field string
		want  string
		run   func(s *Server) error
	}{
		{"vulnerabilities severity", "severity", "Critical,High", func(s *Server) error {
			_, err := s.queryVulnerabilities(ctx, testIdent, QueryVulnInput{Severity: "critical, HIGH"})
			return err
		}},
		{"vulnerabilities kind", "kind", "deployment", func(s *Server) error {
			_, err := s.queryVulnerabilities(ctx, testIdent, QueryVulnInput{Kind: "Deployment"})
			return err
		}},
		{"vulnerabilities cve", "name", "CVE-2024-1234", func(s *Server) error {
			_, err := s.queryVulnerabilities(ctx, testIdent, QueryVulnInput{CVE: "cve-2024-1234"})
			return err
		}},
		{"incidents severity", "incidentSeverity", "High", func(s *Server) error {
			_, err := s.queryIncidents(ctx, testIdent, QueryIncidentsInput{Severity: "high"})
			return err
		}},
		{"risks severity", "severity", "Low", func(s *Server) error {
			_, err := s.queryRisks(ctx, testIdent, QueryRisksInput{Severity: "LOW"})
			return err
		}},
		{"cloud accounts provider", "provider", "aws", func(s *Server) error {
			_, err := s.listCloudAccounts(ctx, testIdent, ListCloudAccountsInput{Provider: "AWS"})
			return err
		}},
		{"cloud posture severity", "severity", "critical", func(s *Server) error {
			_, err := s.queryCloudPosture(ctx, testIdent, QueryCloudPostureInput{Severity: "Critical", ReportGUID: "r1"})
			return err
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := sentFilter(t, c.run)[c.field]; got != c.want {
				t.Errorf("%s sent as %v, want %q", c.field, got, c.want)
			}
		})
	}
}

// An unknown enum value must fail with the valid values and must not reach the
// backend, where it would come back as an empty success.
func TestUnknownEnumValueIsRejectedBeforeTheBackend(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		want string
		run  func(s *Server) error
	}{
		{"vulnerabilities", "Critical, High, Medium, Low, Negligible, Unknown", func(s *Server) error {
			_, err := s.queryVulnerabilities(ctx, testIdent, QueryVulnInput{Severity: "Bogus"})
			return err
		}},
		{"workload vulnerabilities", "Critical, High, Medium, Low, Negligible, Unknown", func(s *Server) error {
			_, err := s.queryWorkloadVulnerabilities(ctx, testIdent, QueryWorkloadVulnInput{Severity: "Bogus"})
			return err
		}},
		{"incidents", "Critical, High, Medium, Low", func(s *Server) error {
			_, err := s.queryIncidents(ctx, testIdent, QueryIncidentsInput{Severity: "Negligible"})
			return err
		}},
		{"risks", "Critical, High, Medium, Low", func(s *Server) error {
			_, err := s.queryRisks(ctx, testIdent, QueryRisksInput{Severity: "Bogus"})
			return err
		}},
		{"cloud accounts", "aws, azure, gcp", func(s *Server) error {
			_, err := s.listCloudAccounts(ctx, testIdent, ListCloudAccountsInput{Provider: "oracle"})
			return err
		}},
		{"cloud posture", "critical, high, medium, low, info, none", func(s *Server) error {
			_, err := s.queryCloudPosture(ctx, testIdent, QueryCloudPostureInput{Severity: "Bogus"})
			return err
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var calls atomic.Int32
			s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.WriteString(w, `{"response":[],"total":{"value":0}}`)
			})
			defer closeFn()
			err := c.run(s)
			if err == nil {
				t.Fatal("want an error")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q does not list the valid values %q", err, c.want)
			}
			if n := calls.Load(); n != 0 {
				t.Errorf("backend was called %d times, want 0", n)
			}
		})
	}
}

const twoVulns = `{"response":[{"name":"CVE-1","severity":"High","epssInfo":{"epss":0.5}},{"name":"CVE-2","severity":"Low"}],"total":{"value":2}}`

func queryVulnFields(t *testing.T, backend string, fields ...string) (QueryResult, error) {
	t.Helper()
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, backend)
	})
	defer closeFn()
	return s.queryVulnerabilities(context.Background(), testIdent, QueryVulnInput{Fields: fields})
}

func TestFieldsNoneExistFails(t *testing.T) {
	_, err := queryVulnFields(t, twoVulns, "nosuchfield", "epssInfo.nope")
	if err == nil {
		t.Fatal("want an error when no requested field exists")
	}
	for _, want := range []string{"nosuchfield", "epssInfo.nope", "epssInfo, name, severity"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

func TestFieldsSomeMissingReturnsRowsWithNote(t *testing.T) {
	out, err := queryVulnFields(t, twoVulns, "name", "nosuchfield")
	if err != nil {
		t.Fatal(err)
	}
	if out.Count != 2 || out.Items[0]["name"] != "CVE-1" {
		t.Errorf("rows = %+v", out.Items)
	}
	if !strings.Contains(out.Note, "nosuchfield") || strings.Contains(out.Note, "present on any returned record: name") {
		t.Errorf("note = %q", out.Note)
	}
}

// A field only some rows carry is a real field.
func TestFieldsPresentOnSomeRowsIsNotReported(t *testing.T) {
	out, err := queryVulnFields(t, twoVulns, "epssInfo.epss")
	if err != nil {
		t.Fatal(err)
	}
	if out.Note != "" {
		t.Errorf("note = %q, want none", out.Note)
	}
}

// With no rows there is nothing to check a name against.
func TestFieldsNotCheckedOnEmptyPage(t *testing.T) {
	out, err := queryVulnFields(t, `{"response":[],"total":{"value":0}}`, "nosuchfield")
	if err != nil {
		t.Fatal(err)
	}
	if out.Note != "" {
		t.Errorf("note = %q, want none", out.Note)
	}
}
