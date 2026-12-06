package tools

import (
	"encoding/json"
	"net/url"
	"strings"
)

// Console links follow the patterns ARMO's own notifications use
// (users-notification-service clients/dashboard.go in armosec/backend) and the
// console's routes. The base URL is config.ConsoleURL (ARMO_CONSOLE_URL); when
// it is unset no row carries a link.

// consoleURLField is the row field that holds the link.
const consoleURLField = "console_url"

// rowLink builds one row's link from its raw backend record. It returns ""
// when the record lacks a part the link needs.
type rowLink func(account string, rec map[string]any) string

// consoleLink joins base, the escaped path segments and the query, with the
// account always set, since the console opens the account the link names.
func consoleLink(base, account string, segments []string, q url.Values) string {
	if base == "" || account == "" {
		return ""
	}
	parts := make([]string, len(segments))
	for i, s := range segments {
		if s == "" {
			return ""
		}
		parts[i] = url.PathEscape(s)
	}
	if q == nil {
		q = url.Values{}
	}
	q.Set("account", account)
	return base + "/" + strings.Join(parts, "/") + "?" + q.Encode()
}

// addLinks sets console_url on each item from the raw record at the same
// index (project keeps the order and one item per record). It is a no-op
// without a console URL.
func (s *Server) addLinks(items []map[string]any, raw []json.RawMessage, account string, link rowLink) {
	if s.Cfg.ConsoleURL == "" || len(items) != len(raw) {
		return
	}
	for i, r := range raw {
		var rec map[string]any
		if json.Unmarshal(r, &rec) != nil {
			continue
		}
		if u := link(account, rec); u != "" {
			items[i][consoleURLField] = u
		}
	}
}

// linked adds links to a page's items; it passes page's result and error through.
func (s *Server) linked(out QueryResult, err error, raw []json.RawMessage, account string, link rowLink) (QueryResult, error) {
	if err == nil {
		s.addLinks(out.Items, raw, account, link)
	}
	return out, err
}

// str reads a string at a dotted path of a decoded record.
func str(rec map[string]any, path string) string {
	var cur any = rec
	for _, k := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = m[k]
	}
	v, _ := cur.(string)
	return v
}

func (s *Server) incidentLink(account string, rec map[string]any) string {
	return consoleLink(s.Cfg.ConsoleURL, account, []string{"runtime-incidents", "details", str(rec, "guid")}, nil)
}

// cveLink opens the CVE list filtered to one CVE, optionally scoped to the
// workload it was found in. With no CVE it opens every CVE of that workload.
func (s *Server) cveLink(account, cve, cluster, namespace, workload string) string {
	if cve == "" && workload == "" {
		return ""
	}
	q := url.Values{}
	if cve != "" {
		q.Set("name", cve)
	}
	for k, v := range map[string]string{"cluster": cluster, "namespace": namespace, "workload": workload} {
		if v != "" {
			q.Set(k, v)
		}
	}
	return consoleLink(s.Cfg.ConsoleURL, account, []string{"vulnerabilities_v2", "cves"}, q)
}

func (s *Server) vulnLink(account string, rec map[string]any) string {
	return s.cveLink(account, str(rec, "name"), "", "", "")
}

func (s *Server) riskLink(account string, rec map[string]any) string {
	id := str(rec, "securityRiskID")
	if id == "" {
		return ""
	}
	q := url.Values{"securityRiskID": {id}}
	if name := str(rec, "securityRiskName"); name != "" {
		q.Set("securityRiskName", name)
	}
	return consoleLink(s.Cfg.ConsoleURL, account, []string{"security-risks"}, q)
}

// workloadLink opens a workload's page. The console's workloads table builds
// the same path from an inventory row's own cluster, namespace, kind and name.
func (s *Server) workloadLink(account string, rec map[string]any) string {
	return consoleLink(s.Cfg.ConsoleURL, account,
		[]string{"workloads", str(rec, "cluster"), str(rec, "namespace"), str(rec, "kind"), str(rec, "workloadName")},
		url.Values{"tab": {"details"}})
}
