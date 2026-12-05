package tools

import (
	"strings"
	"testing"
	"time"
)

func TestParseWindow(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	cases := []struct {
		name               string
		last, since, until string
		from, to           time.Time
		def                bool
	}{
		{name: "nothing is the default", from: now.Add(-7 * day), to: now, def: true},
		{name: "last hours", last: "24h", from: now.Add(-24 * time.Hour), to: now},
		{name: "last days, upper unit", last: "30D", from: now.Add(-30 * day), to: now},
		{name: "last weeks", last: "2w", from: now.Add(-14 * day), to: now},
		{name: "since date to now", since: "2026-12-01", from: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), to: now},
		{name: "until date covers the day", since: "2026-11-01", until: "2026-11-30",
			from: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), to: time.Date(2026, 11, 30, 23, 59, 59, 999999999, time.UTC)},
		{name: "fractional seconds kept", since: "2026-12-01T00:00:00.5Z", from: time.Date(2026, 12, 1, 0, 0, 0, 500000000, time.UTC), to: now},
		{name: "RFC 3339 with offset", since: "2026-12-01T10:00:00+02:00", from: time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC), to: now},
		{name: "only until", until: "2026-12-01T00:00:00Z", from: time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC), to: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w, err := parseWindow(c.last, c.since, c.until, now, defaultIncidentWindow)
			if err != nil {
				t.Fatal(err)
			}
			if !w.From.Equal(c.from) || !w.To.Equal(c.to) || w.Default != c.def {
				t.Errorf("got %v..%v default=%v, want %v..%v default=%v", w.From, w.To, w.Default, c.from, c.to, c.def)
			}
		})
	}
}

func TestParseWindowErrors(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name, last, since, until, want string
	}{
		{"last and since", "7d", "2026-12-01", "", "not both"},
		{"no unit", "7", "", "", "invalid last"},
		{"unknown unit", "7m", "", "", "invalid last"},
		{"zero", "0d", "", "", "invalid last"},
		{"negative", "-1d", "", "", "invalid last"},
		{"too long", "400d", "", "", "366 days"},
		{"bad date", "", "yesterday", "", "invalid since"},
		{"since after until", "", "2026-12-02", "2026-12-01", "must be before"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := parseWindow(c.last, c.since, c.until, now, defaultIncidentWindow)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want it to mention %q", err, c.want)
			}
		})
	}
}
