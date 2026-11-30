package tools

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const cheatsheetText = `# ARMO MCP field & enum cheatsheet

## Filter values
- Enum filters (severity, provider) accept any letter case; the server rewrites them to the
  exact text the backend matches. A value that is not valid fails with the list of valid values.
- Several values: separate with commas, e.g. "critical,high" matches either.
- query_vulnerabilities, query_workload_vulnerabilities severity: Critical, High, Medium, Low, Negligible, Unknown
- query_incidents, query_risks severity: Critical, High, Medium, Low
- query_cloud_posture severity: critical, high, medium, low, info, none
- list_cloud_accounts provider: aws, azure, gcp
- Names (cluster, namespace, workload, framework) match in any letter case; several names: separate with commas.

## Selecting fields
- Omit "fields" to get a compact summary projection (recommended, small).
- Pass "fields" as dotted paths (e.g. "epssInfo.epss") to pick specific fields.
- A field that no returned record has is reported: the call fails when none of the requested
  fields exist, and otherwise the result carries a "note" naming the missing ones.
- Pass "full": true only when you truly need every field (large responses).

## Paging
- "page" is 1-based (default 1). "page_size" defaults to 25, max 100.
- query_attack_chains is slow per row: "page_size" defaults to 10, max 25.
- Each result includes total, page, page_size, count. Increase "page" to get more.
- An empty page carries a "note": either the page is past the end (it names the last page), or
  the filters match nothing (it says how many items exist without them).
- query_posture covers the latest scan of each cluster only.
- A result is at most 60 KB. A larger page is cut to the items that fit and the "note" says how many were returned and how to get the rest.
- query_incidents "status" is the triage state: Open, Investigating, Dismissed or Resolved.

## Tools
- query_vulnerabilities: filters "severity" (Critical/High/Medium/Low), "cve", "cluster", "namespace", "workload", "kind", "in_use" (true/false) and "exploitable" (true: known exploited or EPSS 0.10+). Workload filters list the CVEs of that workload.
- query_workload_vulnerabilities: by default one row per workload with "cves_by_severity" (all distinct CVEs of the workload, not affected by the CVE filters), "matching_findings" and "top_cves" (the 5 worst CVEs that match the filters). Set "all_cves" for one row per workload and CVE; that is large, so set "workload" or other filters with it. Same scope and CVE filters as query_vulnerabilities (cluster, namespace, kind, workload; severity, cve, in_use, exploitable). Pages over workloads: "page_size" is workloads (default 10, max 25) and "total" counts workloads. For a full export keep calling until you have covered total workloads. With "cve" set, the pages hold only the workloads that have that CVE and "total" counts only those; "which workloads have CVE-X" is one call when total is 25 or less, otherwise keep paging until you have covered total.
- query_posture: filter "framework" (a compliance framework name)
- query_incidents: filter "severity" (Critical/High/Medium/Low)
- query_risks: filter "severity" (Critical/High/Medium/Low)
- query_images: no filter (paging + fields)
- list_inventory: no filter (paging + fields)
- list_repositories: no filter (paging + fields)
- query_attack_chains: no filter (paging + fields)
- list_cloud_accounts: filter "provider" (aws/azure/gcp)
- query_cloud_posture: filter "severity" (critical/high/medium/low/info/none) and/or "framework"
- query_cloud_compliance: no filter (paging + fields)
- list_accounts: no parameters; lists the accounts the user can query, by name and customerGUID

Every tool except list_accounts takes "account": a customerGUID or exact name from
list_accounts. Omit it for the account the user signed in to. Results carry
"account" with the customerGUID and name they came from.
`

func (s *Server) registerResources(m *mcp.Server) {
	m.AddResource(
		&mcp.Resource{
			URI:         "armo://cheatsheets/fields",
			Name:        "field-cheatsheet",
			Description: "Valid filter values, field-selection rules, and paging semantics for ARMO MCP tools.",
			MIMEType:    "text/markdown",
		},
		func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			return &mcp.ReadResourceResult{
				Contents: []*mcp.ResourceContents{{
					URI:      "armo://cheatsheets/fields",
					MIMEType: "text/markdown",
					Text:     cheatsheetText,
				}},
			}, nil
		},
	)
}
