package tools

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// defaultIncidentWindow is the time window query_incidents applies when the
// caller gives none. An account can hold tens of thousands of incidents (62,371
// on a dev account); reading all of them took 11.9 s cold, a one-day window 0.9 s.
const defaultIncidentWindow = 7 * 24 * time.Hour

// maxLast caps "last" so a typo such as "7000d" fails instead of reading years of data.
const maxLast = 366 * 24 * time.Hour

// timeWindow is a closed time range [From, To] in UTC.
type timeWindow struct {
	From, To time.Time
	// Default says the caller gave no window and the server applied defaultIncidentWindow.
	Default bool
}

// parseWindow turns the time parameters of a tool into a window.
//
//   - last: a duration back from now, a number and a unit: "24h", "7d", "2w" (hours, days, weeks).
//   - since, until: a date ("2026-12-01", read as UTC midnight) or an RFC 3339 time.
//     A date for until covers that whole day.
//
// last cannot be combined with since or until. With none of them, the window is
// the last def, marked Default. With only since, it runs to now; with only until,
// it starts def before until.
func parseWindow(last, since, until string, now time.Time, def time.Duration) (timeWindow, error) {
	last, since, until = strings.TrimSpace(last), strings.TrimSpace(since), strings.TrimSpace(until)
	now = now.UTC()
	if last != "" {
		if since != "" || until != "" {
			return timeWindow{}, fmt.Errorf(`use either "last" or "since"/"until", not both`)
		}
		d, err := parseLast(last)
		if err != nil {
			return timeWindow{}, err
		}
		return timeWindow{From: now.Add(-d), To: now}, nil
	}
	if since == "" && until == "" {
		return timeWindow{From: now.Add(-def), To: now, Default: true}, nil
	}
	w := timeWindow{To: now}
	if until != "" {
		t, err := parseTime("until", until, true)
		if err != nil {
			return timeWindow{}, err
		}
		w.To = t
	}
	if since != "" {
		t, err := parseTime("since", since, false)
		if err != nil {
			return timeWindow{}, err
		}
		w.From = t
	} else {
		w.From = w.To.Add(-def)
	}
	if !w.From.Before(w.To) {
		return timeWindow{}, fmt.Errorf(`"since" (%s) must be before "until" (%s)`, w.From.Format(time.RFC3339), w.To.Format(time.RFC3339))
	}
	return w, nil
}

func parseLast(in string) (time.Duration, error) {
	bad := fmt.Errorf(`invalid last %q: use a number and a unit, h (hours), d (days) or w (weeks), for example "24h", "7d" or "30d"`, in)
	if len(in) < 2 {
		return 0, bad
	}
	n, err := strconv.Atoi(in[:len(in)-1])
	if err != nil || n <= 0 {
		return 0, bad
	}
	var unit time.Duration
	switch strings.ToLower(in[len(in)-1:]) {
	case "h":
		unit = time.Hour
	case "d":
		unit = 24 * time.Hour
	case "w":
		unit = 7 * 24 * time.Hour
	default:
		return 0, bad
	}
	if time.Duration(n) > maxLast/unit {
		return 0, fmt.Errorf("invalid last %q: at most 366 days", in)
	}
	return time.Duration(n) * unit, nil
}

// parseTime reads a date or an RFC 3339 time. endOfDay moves a bare date to the
// last instant of that day, so until "2026-12-01" includes the whole of December 1.
func parseTime(param, in string, endOfDay bool) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, in); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.DateOnly, in); err == nil {
		if endOfDay {
			return t.Add(24*time.Hour - time.Nanosecond), nil
		}
		return t, nil
	}
	return time.Time{}, fmt.Errorf(`invalid %s %q: use a date such as "2026-12-01" or an RFC 3339 time such as "2026-12-01T08:00:00Z"`, param, in)
}
