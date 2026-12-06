package tools

import (
	"net/http"
	"sync"
	"time"

	"github.com/armosec/armo-mcp/internal/armo"
	"github.com/armosec/armo-mcp/internal/auth"
	"github.com/armosec/armo-mcp/internal/cache"
	"github.com/armosec/armo-mcp/internal/config"
	"github.com/armosec/armo-mcp/internal/limit"
	"github.com/armosec/armo-mcp/internal/metrics"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type Server struct {
	Client *armo.Client
	Auth   auth.Authenticator
	Cfg    config.Config

	// Limiter, Cache and Metrics are all optional (nil-able): unset means the
	// corresponding stage of the call funnel (internal/tools/call.go) is
	// skipped, so stdio mode and unit tests work without wiring any of them.
	Limiter *limit.Limiter
	Cache   *cache.Cache[QueryResult]
	Metrics *metrics.Metrics
	// MaxResponseBytes is the size budget of one tool result as JSON. Zero means the default (60 KB).
	MaxResponseBytes int
	// Accounts caches each OAuth token's account list with names. Nil looks
	// the list up on every call.
	Accounts *cache.Cache[[]armo.Account]
	// CloudReports caches each tenant's latest cloud scan report GUIDs, the scope
	// of every query_cloud_posture call that names no report. Nil looks them up
	// on every call.
	CloudReports *cache.Cache[[]string]
	// Now returns the current time, for time windows. Nil means time.Now; tests set it.
	Now func() time.Time

	// Name-lookup state, set up on first use: token hashes whose lookup failed
	// recently, and the lookups in flight.
	accountOnce     sync.Once
	accountFailures *cache.Cache[struct{}]
	accountMu       sync.Mutex
	accountInflight map[string]*accountLookup
}

// resolveIdentity extracts the caller's identity for a tool call. It reads the
// request's HTTP headers when present (HTTP transport) and tolerates their
// absence (stdio transport, where GetExtra() and its Header are nil) — the
// configured Authenticator decides what to do with a nil header set. The
// caller's User-Agent, if any, is kept so the client can forward it.
func (s *Server) resolveIdentity(req *mcp.CallToolRequest) (armo.Identity, error) {
	var h http.Header
	if ex := req.GetExtra(); ex != nil {
		h = ex.Header
	}
	ident, err := s.Auth.Resolve(h)
	if err != nil {
		return ident, err
	}
	ident.ClientUA = h.Get("User-Agent")
	return ident, nil
}

type QueryResult struct {
	Total    int              `json:"total" jsonschema:"total matching items on the backend"`
	Page     int              `json:"page" jsonschema:"1-based page returned"`
	PageSize int              `json:"page_size" jsonschema:"page size used"`
	Count    int              `json:"count" jsonschema:"number of items in this page"`
	Items    []map[string]any `json:"items" jsonschema:"the projected result items"`
	Account  *AccountRef      `json:"account,omitempty" jsonschema:"the ARMO account these results are from"`
	Note     string           `json:"note,omitempty" jsonschema:"a caveat about these results, when there is one"`
}

// Register wires every tool onto the given MCP server. Descriptions say which
// questions a tool answers; what applies to all tools lives in Instructions.
func (s *Server) Register(m *mcp.Server) {
	mcp.AddTool(m, readOnlyTool("query_vulnerabilities", "Query vulnerabilities (CVEs)",
		"Answers: which CVEs affect my clusters, which are exploitable or loaded at runtime, which CVEs a workload has. One row per CVE finding, worst first. For CVEs grouped per workload use query_workload_vulnerabilities."),
		s.QueryVulnerabilities)
	mcp.AddTool(m, readOnlyTool("query_workload_vulnerabilities", "Query vulnerabilities per workload",
		"Answers: which workloads are most vulnerable, which workloads have CVE-X, what each workload's worst CVEs are. Default: one row per workload with CVE counts by severity and its 5 worst matching CVEs; all_cves gives one row per workload and CVE (large, so filter). Pages over workloads (default 10, max 25): keep paging until you cover total. With cve set, only workloads with that CVE are counted. in_use is account-wide, not per workload."),
		s.QueryWorkloadVulnerabilities)
	mcp.AddTool(m, readOnlyTool("query_posture", "Query Kubernetes posture",
		"Answers: how my clusters score on a framework (NSA, MITRE, CIS...), which configuration controls fail and how many resources each affects. Latest scan of each cluster only, failed controls first."),
		s.QueryPosture)
	mcp.AddTool(m, readOnlyTool("query_incidents", "Query runtime incidents",
		"Answers: what suspicious behavior the in-cluster sensor detected, which incidents are open and how severe they are. Newest first, from the last 7 days unless last or since/until is given."),
		s.QueryIncidents)
	mcp.AddTool(m, readOnlyTool("query_images", "Query container images",
		"Answers: which container images run in my clusters, how many CVEs of each severity each image has, which images to fix first. Most critical CVEs first."),
		s.QueryImages)
	mcp.AddTool(m, readOnlyTool("query_risks", "Query security risks",
		"Answers: what to fix first. Risks are ARMO's prioritized issues, combining CVEs, misconfigurations and exposure. Critical first."),
		s.QueryRisks)
	mcp.AddTool(m, readOnlyTool("list_inventory", "List assets",
		"Answers: which workloads ARMO sees, which are internet facing or privileged, by kind, cluster and namespace."),
		s.ListInventory)
	mcp.AddTool(m, readOnlyTool("list_repositories", "List code repositories",
		"Answers: which source repositories are connected to ARMO and how their IaC and repository posture scores."),
		s.ListRepositories)
	mcp.AddTool(m, readOnlyTool("query_attack_chains", "Query attack chains",
		"Answers: how an attacker could get from an exposed workload to sensitive assets, and which chains to break first. Slow per row: default 10, max 25 per page."),
		s.QueryAttackChains)
	mcp.AddTool(m, readOnlyTool("list_cloud_accounts", "List cloud accounts",
		"Answers: which AWS, Azure and GCP accounts are connected and how their cloud posture scores."),
		s.ListCloudAccounts)
	mcp.AddTool(m, readOnlyTool("query_cloud_posture", "Query cloud posture",
		"Answers: which cloud controls fail, how severe they are and how many resources each affects, across the latest scan of every cloud account."),
		s.QueryCloudPosture)
	mcp.AddTool(m, readOnlyTool("query_cloud_compliance", "Query cloud compliance",
		"Answers: how each cloud account scores on each compliance framework (CIS, SOC 2, NIST...)."),
		s.QueryCloudCompliance)
	mcp.AddTool(m, readOnlyTool("list_accounts", "List ARMO accounts",
		"Answers: which ARMO accounts the user can read. Gives each account's name and customerGUID; active marks the signed-in account, which other tools use by default. Pass a name or customerGUID as another tool's account parameter."),
		s.ListAccounts)
	s.registerResources(m)
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}
