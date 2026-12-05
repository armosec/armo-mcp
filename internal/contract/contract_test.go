package contract

import (
	"strings"
	"testing"
)

func TestEnumNormalize(t *testing.T) {
	cases := []struct {
		name string
		enum Enum
		in   string
		want string
	}{
		{"empty stays empty", VulnSeverity, "", ""},
		{"blank stays empty", VulnSeverity, "  ", ""},
		{"exact", VulnSeverity, "Critical", "Critical"},
		{"lower to title", VulnSeverity, "critical", "Critical"},
		{"upper to title", IncidentSeverity, "HIGH", "High"},
		{"title to lower for cloud", CloudSeverity, "Critical", "critical"},
		{"trims space", RiskSeverity, " low ", "Low"},
		{"several values", VulnSeverity, "critical, HIGH", "Critical,High"},
		{"drops empty parts", VulnSeverity, "critical,,high,", "Critical,High"},
		{"provider", CloudProvider, "AWS", "aws"},
		{"posture status to lower", PostureStatus, "Failed", "failed"},
		{"several posture statuses", PostureStatus, "FAILED,skipped", "failed,skipped"},
		{"incident status to title", IncidentStatus, "open", "Open"},
		{"several incident statuses", IncidentStatus, "open, INVESTIGATING", "Open,Investigating"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := c.enum.Normalize(c.in)
			if err != nil {
				t.Fatalf("err: %v", err)
			}
			if got != c.want {
				t.Errorf("Normalize(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestEnumNormalizeRejectsUnknown(t *testing.T) {
	_, err := VulnSeverity.Normalize("critical,bogus")
	if err == nil {
		t.Fatal("want an error for an unknown value")
	}
	for _, want := range []string{`"bogus"`, "severity", "Critical, High, Medium, Low, Negligible, Unknown"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
	// Only separators is not "no filter".
	for _, in := range []string{",", " , ,"} {
		if _, err := VulnSeverity.Normalize(in); err == nil {
			t.Errorf("Normalize(%q): want an error", in)
		}
	}
	// A value valid for one endpoint is not valid for another.
	if _, err := IncidentSeverity.Normalize("Negligible"); err == nil {
		t.Error("Negligible is not an incident severity")
	}
}

func TestVulnWorkloadKind(t *testing.T) {
	if got := VulnWorkloadKind(" Deployment "); got != "deployment" {
		t.Errorf("got %q", got)
	}
}

func TestName(t *testing.T) {
	cases := map[string]string{
		"":        "",
		" , ":     "",
		"Prod":    "Prod|equal&ignorecase",
		" a , B ": "a|equal&ignorecase,B|equal&ignorecase",
	}
	for in, want := range cases {
		got, err := Name("cluster", in)
		if err != nil || got != want {
			t.Errorf("Name(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
	// A backend operator never reaches the backend.
	if _, err := Name("cluster", "prod|like"); err == nil || !strings.Contains(err.Error(), "cluster") {
		t.Errorf("want an error naming the parameter, got %v", err)
	}
}

func TestVulnName(t *testing.T) {
	cases := map[string]string{
		"cve-2024-1234":       "CVE-2024-1234",
		" CVE-2024-1234 ":     "CVE-2024-1234",
		"GHSA-abcd-efgh-ijkl": "GHSA-abcd-efgh-ijkl",
		"":                    "",
	}
	for in, want := range cases {
		if got := VulnName(in); got != want {
			t.Errorf("VulnName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestExactName(t *testing.T) {
	cases := map[string]string{
		"":                "",
		" , ":             "",
		"Prod":            "Prod",
		" a , B ":         "a,B",
		"Defense Evasion": "Defense Evasion",
	}
	for in, want := range cases {
		got, err := ExactName("cluster", in)
		if err != nil || got != want {
			t.Errorf("ExactName(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
	if _, err := ExactName("category", "x|regex"); err == nil || !strings.Contains(err.Error(), "category") {
		t.Errorf("want an error naming the parameter, got %v", err)
	}
}

func TestStatusEnumsRejectOtherEndpointsValues(t *testing.T) {
	// Incident triage states are not posture states, and the reverse.
	if _, err := PostureStatus.Normalize("Open"); err == nil {
		t.Error("Open is not a posture status")
	}
	if _, err := IncidentStatus.Normalize("failed"); err == nil {
		t.Error("failed is not an incident status")
	}
	// attributes.incidentStatus holds "completed"; it is not the triage state.
	if _, err := IncidentStatus.Normalize("completed"); err == nil {
		t.Error("completed is not a triage status")
	}
}
