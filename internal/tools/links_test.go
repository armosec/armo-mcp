package tools

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/armosec/armo-mcp/internal/armo"
)

const testConsole = "https://cloud-dev.armosec.io"

func TestConsoleLink(t *testing.T) {
	got := consoleLink(testConsole, "g1", []string{"workloads", "c 1", "ns", "Deployment", "a/b"}, nil)
	want := testConsole + "/workloads/c%201/ns/Deployment/a%2Fb?account=g1"
	if got != want {
		t.Errorf("consoleLink = %q, want %q", got, want)
	}
	for name, u := range map[string]string{
		"no base":         consoleLink("", "g1", []string{"x"}, nil),
		"no account":      consoleLink(testConsole, "", []string{"x"}, nil),
		"missing segment": consoleLink(testConsole, "g1", []string{"x", ""}, nil),
	} {
		if u != "" {
			t.Errorf("%s: got %q, want no link", name, u)
		}
	}
}

// linkServer answers every list call with one row and has a console URL set.
func linkServer(t *testing.T, row string) (*Server, func()) {
	t.Helper()
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"response":[`+row+`],"total":{"value":1}}`)
	})
	s.Cfg.ConsoleURL = testConsole
	return s, closeFn
}

func TestRowsCarryConsoleLinks(t *testing.T) {
	ctx := context.Background()
	ident := armo.Identity{CustomerGUID: "g1", APIKey: "k"}
	cases := []struct {
		name string
		row  string
		call func(*Server) (QueryResult, error)
		want string
	}{
		{"incident", `{"guid":"inc-1","name":"x"}`,
			func(s *Server) (QueryResult, error) { return s.queryIncidents(ctx, ident, QueryIncidentsInput{}) },
			"/runtime-incidents/details/inc-1?account=g1"},
		{"cve", `{"name":"CVE-2026-1","severity":"High"}`,
			func(s *Server) (QueryResult, error) { return s.queryVulnerabilities(ctx, ident, QueryVulnInput{}) },
			"/vulnerabilities_v2/cves?account=g1&name=CVE-2026-1"},
		{"risk", `{"securityRiskID":"R_0037","securityRiskName":"Workload with secrets"}`,
			func(s *Server) (QueryResult, error) { return s.queryRisks(ctx, ident, QueryRisksInput{}) },
			"/security-risks?account=g1&securityRiskID=R_0037&securityRiskName=Workload+with+secrets"},
		{"workload", `{"cluster":"c1","namespace":"ns1","kind":"Deployment","workloadName":"web"}`,
			func(s *Server) (QueryResult, error) { return s.listInventory(ctx, ident, ListInventoryInput{}) },
			"/workloads/c1/ns1/Deployment/web?account=g1&tab=details"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, closeFn := linkServer(t, c.row)
			defer closeFn()
			out, err := c.call(s)
			if err != nil {
				t.Fatal(err)
			}
			if len(out.Items) != 1 || out.Items[0][consoleURLField] != testConsole+c.want {
				t.Errorf("items = %v, want console_url %s", out.Items, testConsole+c.want)
			}
			// Without a console URL there is no link at all.
			s.Cfg.ConsoleURL = ""
			out, err = c.call(s)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := out.Items[0][consoleURLField]; ok {
				t.Errorf("console_url set with no ARMO_CONSOLE_URL: %v", out.Items[0])
			}
		})
	}
}

func TestVulnSummaryShowsFixAndKEV(t *testing.T) {
	s, closeFn := linkServer(t, `{"name":"CVE-2026-1","componentInfo":{"name":"php-cli","version":"7.4.33","fixVersions":["8.2.35"],"pathsInfo":null},"cisaKevInfo":{"dateAdded":"2026-10-26","notes":"long"}}`)
	defer closeFn()
	out, err := s.queryVulnerabilities(context.Background(), testIdent, QueryVulnInput{})
	if err != nil {
		t.Fatal(err)
	}
	it := out.Items[0]
	comp, _ := it["componentInfo"].(map[string]any)
	kev, _ := it["cisaKevInfo"].(map[string]any)
	if fv, _ := comp["fixVersions"].([]any); len(fv) != 1 || fv[0] != "8.2.35" {
		t.Errorf("componentInfo = %v, want fixVersions [8.2.35]", comp)
	}
	if _, ok := comp["pathsInfo"]; ok {
		t.Errorf("componentInfo = %v, want only the summary fields", comp)
	}
	if kev["dateAdded"] != "2026-10-26" || len(kev) != 1 {
		t.Errorf("cisaKevInfo = %v, want only dateAdded", kev)
	}
}

func TestWorkloadCVEsCarryFixAndLink(t *testing.T) {
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/vulnerability_v2/workload/list") {
			_, _ = io.WriteString(w, `{"response":[{"cluster":"c1","namespace":"ns1","kind":"deployment","name":"web"}],"total":{"value":1}}`)
			return
		}
		_, _ = io.WriteString(w, `{"response":[{"name":"CVE-1","severity":"High","componentInfo":{"name":"openssl","fixVersions":["3.0.9"]}}],"total":{"value":1}}`)
	})
	defer closeFn()
	s.Cfg.ConsoleURL = testConsole
	out, err := s.queryWorkloadVulnerabilities(context.Background(), armo.Identity{CustomerGUID: "g1", APIKey: "k"},
		QueryWorkloadVulnInput{Workload: "web", CVE: "CVE-1", AllCVEs: true})
	if err != nil {
		t.Fatal(err)
	}
	row := out.Items[0]
	want := testConsole + "/vulnerabilities_v2/cves?account=g1&cluster=c1&name=CVE-1&namespace=ns1&workload=web"
	if row[consoleURLField] != want {
		t.Errorf("console_url = %v, want %s", row[consoleURLField], want)
	}
	if comp, _ := row["componentInfo"].(map[string]any); comp["name"] != "openssl" {
		t.Errorf("componentInfo = %v, want the package and its fix versions", row["componentInfo"])
	}
}

func TestWorkloadSummaryRowCarriesLink(t *testing.T) {
	s, closeFn := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/vulnerability_v2/workload/list") {
			_, _ = io.WriteString(w, `{"response":[{"cluster":"c1","namespace":"ns1","kind":"deployment","name":"web"}],"total":{"value":1}}`)
			return
		}
		_, _ = io.WriteString(w, `{"response":[{"name":"CVE-1","severity":"High"}],"total":{"value":1}}`)
	})
	defer closeFn()
	s.Cfg.ConsoleURL = testConsole
	out, err := s.queryWorkloadVulnerabilities(context.Background(), armo.Identity{CustomerGUID: "g1", APIKey: "k"}, QueryWorkloadVulnInput{})
	if err != nil {
		t.Fatal(err)
	}
	want := testConsole + "/vulnerabilities_v2/cves?account=g1&cluster=c1&namespace=ns1&workload=web"
	if got := out.Items[0][consoleURLField]; got != want {
		t.Errorf("summary console_url = %v, want %s", got, want)
	}
}
