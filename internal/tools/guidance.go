package tools

import (
	"sync"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Instructions is sent to the client in the initialize response. Clients put it
// in the model's context once, so it carries what applies to every tool: the
// domain map, which tool answers which question, and how results relate.
// Keep it under maxInstructionsLen; a test enforces that.
const Instructions = `ARMO tools read the security findings of the user's ARMO account. Every tool is read-only.

Domains and tools:
- Kubernetes vulnerabilities (CVEs in workload images): query_vulnerabilities lists CVE findings; query_workload_vulnerabilities groups them per workload.
- Container images: query_images lists images with CVE counts.
- Kubernetes posture (configuration controls of frameworks such as NSA, MITRE, CIS): query_posture.
- Security risks (ARMO's prioritized issues, combining CVEs, posture and exposure): query_risks.
- Attack chains (paths from an exposed workload toward sensitive assets): query_attack_chains.
- Runtime incidents (suspicious behavior detected by the in-cluster sensor): query_incidents.
- Assets (workloads and cloud resources): list_inventory.
- Cloud security (CSPM): list_cloud_accounts for connected cloud accounts, query_cloud_posture for failed cloud controls, query_cloud_compliance for framework scores.
- Code: list_repositories for connected repositories and their IaC posture.
- Accounts: list_accounts lists the ARMO accounts the user can read.

Which tool for which question:
- "What should I fix first?": query_risks, then query_attack_chains for exposed paths.
- "Which CVEs matter?": query_vulnerabilities with exploitable=true and/or in_use=true, severity Critical or High.
- "Which workloads have CVE-X?" or "CVEs per workload": query_workload_vulnerabilities with cve set.
- "How do I fix CVE-X in workload Y?": query_workload_vulnerabilities with cve and workload; each CVE shows its package, fixVersions and, when CISA lists it as known exploited, cisaKevInfo.dateAdded.
- "What happened at runtime?": query_incidents. It covers the last 7 days unless you pass last (for example 30d) or since/until.
- "Are we compliant with framework X?": query_posture (Kubernetes) or query_cloud_compliance and query_cloud_posture (cloud).
- "What do we run?": list_inventory, query_images. "Which workloads are internet facing?": list_inventory with risk_factor.

How results relate: a risk or an attack chain often comes from a CVE or a failed control on a workload. Their summaries name the cluster, not each workload. To drill into a workload, take its name from list_inventory or query_workload_vulnerabilities and pass it as the workload filter of query_vulnerabilities. in_use means the vulnerable package is loaded at runtime somewhere in the account, which makes the CVE more urgent.

Working with results:
- Each result has total, page, page_size, count and items. When total is more than count, ask for the next page instead of guessing.
- A "note" in a result explains a cut, an empty page or a missing field; read it and tell the user when it matters.
- Omit "fields" for a compact summary. When the summary lacks what you need, ask for specific "fields" (dotted paths), or "full": true where the tool has it. query_workload_vulnerabilities has no "full": use all_cves or fields.
- Filters: names (cluster, namespace, workload, framework, category, registry, kind) and enums (severity, status, provider, risk_factor) match in any letter case, except the cluster and namespace of query_incidents, which must match exactly; separate several values with commas. An invalid value fails with the list of valid values.
- Sort: list tools that sort take one key from their sort parameter, worst or newest first by default; append :asc or :desc to change direction.
- Links: rows of incidents, CVEs, risks and workloads carry console_url, which opens the item in the ARMO console; share it when the user wants to see or act on an item.
- Accounts: tools use the account the user signed in to. If the user names another account, call list_accounts and pass its name or customerGUID as "account". Results carry the account they came from.

Answer with what the data shows, cite counts, and say when a result was cut or filtered.`

// maxInstructionsLen keeps Instructions short enough to sit in every
// conversation's context. Some clients cut longer text.
const maxInstructionsLen = 4000

// toolAnnotations marks a tool as read-only, idempotent and closed-world: it only
// reads the caller's own ARMO data and never changes anything.
func toolAnnotations(title string) *mcp.ToolAnnotations {
	f := false
	return &mcp.ToolAnnotations{
		Title:           title,
		ReadOnlyHint:    true,
		DestructiveHint: &f,
		IdempotentHint:  true,
		OpenWorldHint:   &f,
	}
}

// readOnlyTool builds the metadata of one tool. Every tool returns QueryResult,
// so they share one output schema, kept without descriptions: the same text
// repeated on every tool made up almost half of tools/list.
func readOnlyTool(name, title, description string) *mcp.Tool {
	return &mcp.Tool{
		Name:         name,
		Title:        title,
		Description:  description,
		Annotations:  toolAnnotations(title),
		OutputSchema: queryResultSchema(),
	}
}

var (
	queryResultSchemaOnce sync.Once
	queryResultSchemaVal  *jsonschema.Schema
)

// queryResultSchema is the JSON Schema of QueryResult with every description
// removed. The SDK still validates each result against it.
func queryResultSchema() *jsonschema.Schema {
	queryResultSchemaOnce.Do(func() {
		s, err := jsonschema.For[QueryResult](nil)
		if err != nil {
			panic("tools: QueryResult schema: " + err.Error())
		}
		stripDescriptions(s)
		queryResultSchemaVal = s
	})
	// Each tool gets its own copy: the SDK may resolve and annotate the schema it is given.
	return queryResultSchemaVal.CloneSchemas()
}

func stripDescriptions(s *jsonschema.Schema) {
	if s == nil {
		return
	}
	s.Description = ""
	for _, p := range s.Properties {
		stripDescriptions(p)
	}
	stripDescriptions(s.Items)
	stripDescriptions(s.AdditionalProperties)
}
