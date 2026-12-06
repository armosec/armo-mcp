# Fix info and console links

CVE rows say how to fix the CVE, and rows of incidents, CVEs, risks and workloads link
to the item in the ARMO console.

## The problem

An assistant asked "how do I fix CVE-X in workload Y?" saw the CVE, its severity and its
package, but not the version that fixes it, and had no link to hand the user. The
backend already returns both the fix versions and the CISA KEV entry on every CVE row;
the summary dropped them. No backend route returns console links.

## Fix version and KEV

`query_vulnerabilities` and `query_workload_vulnerabilities` add to their summary:

| Field | What it is |
|---|---|
| `componentInfo.name`, `componentInfo.version` | the vulnerable package and its installed version (already in the `query_vulnerabilities` summary) |
| `componentInfo.fixVersions` | package versions that fix the CVE; empty when none is known |
| `cisaKevInfo.dateAdded` | set only when the CVE is in CISA's Known Exploited Vulnerabilities catalog |

The fields are `vulnSummaryFields` and `workloadVulnFields` in `internal/tools`.
`query_workload_vulnerabilities` shows one row per CVE in a workload: when a CVE sits in
two packages of one workload, the row shows the first package, the worst finding.

## Console links

With `ARMO_CONSOLE_URL` set (see [configuration](../configuration.md)), each row gets a
`console_url`. The paths follow the links ARMO's own notifications send
(`users-notification-service`, `clients/dashboard.go` in `armosec/backend`) and the
console's routes. Every link carries `account`, the account the row came from.

| Tool | Opens | Path |
|---|---|---|
| `query_incidents` | the incident | `/runtime-incidents/details/{guid}` |
| `query_vulnerabilities` | the CVE list filtered to the CVE | `/vulnerabilities_v2/cves?name={cve}` |
| `query_workload_vulnerabilities` | each CVE scoped to the workload; the default summary row opens every CVE of the workload | adds `cluster`, `namespace`, `workload` (no `name` on the summary row) |
| `query_risks` | the security risk | `/security-risks?securityRiskID=&securityRiskName=` |
| `list_inventory` | the workload page | `/workloads/{cluster}/{namespace}/{kind}/{workloadName}?tab=details` |

The workload path uses the inventory row's own values, as the console's workloads table
does. Path parts are escaped, and a row missing a part gets no link. `ARMO_CONSOLE_URL` with a query, a bare `?` or a fragment fails startup, since paths are appended to it.

Links are built in `internal/tools/links.go` (`consoleLink`, `addLinks`). They are added
after the summary, so they appear with `fields` and `full` too.

Not linked: posture controls (rows are account-wide; the console has no page per
control), attack chains, images, cloud tools and repositories.

### Why there is no default

A default would send every deployment's links to one environment's console, the same
reason the OAuth settings have none. Unset means rows carry no `console_url`.
