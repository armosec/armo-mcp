# Filter values, field selection, empty results and errors

How armo-mcp turns what an assistant types into what the ARMO backend matches, and why
a wrong value is an error and not an empty result.

## The problem

The backend's list endpoints match filter values exactly and case-sensitively, and the
casing is not the same on every endpoint: severity is `Critical` for CVEs, incidents and
risks, and `critical` for cloud controls. A value in the wrong case, or one that does not
exist, is not rejected. The backend answers with zero rows, which an assistant reads as
"nothing found" and reports to the user as a fact.

Field selection had the same shape: a `fields` entry that no record has produced rows of
empty objects.

## The rule

A tool never sends caller text to the backend as is.

| Input | What the server does |
|---|---|
| Severity, status, provider, risk factor (closed sets) | Accepts any letter case, sends the backend's exact text. Several values separated by commas match any of them. A value outside the set, or a value made only of commas, fails before any backend call, with the list of valid values. |
| CVE ID (`cve`) | A `CVE-...` ID is sent upper case. Other IDs are sent as given. |
| Workload kind (`kind`) on the CVE tools | Sent lower case. |
| `fields` | If none of the requested fields exists on any returned record, the call fails and lists the fields the records have. If only some are missing, the rows are returned with a `note` naming them. A page with no rows is not checked. `query_workload_vulnerabilities` applies the same rule across all workloads of the page: a field is missing only when no finding of any workload has it. |
| Names (cluster, namespace, workload, framework, risk category, registry, inventory kind and provider) | Matched in any letter case, using the backend's `\|equal&ignorecase` flag on each name. Several names separated by commas match any of them. A name containing `\|` (a backend match operator) fails before any backend call. |
| Names on `query_incidents` (cluster, namespace) | Sent as given, trimmed, so letter case matters. Incidents are stored in MongoDB, where the backend drops the ignorecase flag on an exact match. Several names separated by commas match any of them; a name containing `\|` fails before any backend call. |
| Time window on `query_incidents` (`last`, `since`, `until`) | `last` is a number and `h`, `d` or `w` (at most 366 days). `since` and `until` take a date (`2026-12-01`; `until` covers the whole day) or an RFC 3339 time. `last` together with `since` or `until`, a bad value, or `since` not before `until` fails before any backend call. |

The valid values per tool:

| Tool | Parameter | Values |
|---|---|---|
| `query_vulnerabilities`, `query_workload_vulnerabilities` | `severity` | Critical, High, Medium, Low, Negligible, Unknown |
| `query_incidents`, `query_risks` | `severity` | Critical, High, Medium, Low |
| `query_cloud_posture` | `severity` | critical, high, medium, low, info, none |
| `list_cloud_accounts` | `provider` | aws, azure, gcp |
| `query_posture` | `status` | failed, passed, skipped, error |
| `query_incidents` | `status` | Open, Investigating, Dismissed, Resolved |
| `list_inventory` | `status` | completed, partial, learning, missing, unavailable (how far the runtime sensor got learning the workload) |
| `list_inventory` | `risk_factor` | Internet facing, External facing, Privileged, Secret access, Data access, Host access, AI/LLM client, AI/LLM service |

`risk_factor` is the one closed set the backend cannot match in any letter case: the field
is an array, where the ignorecase flag is a backend 500. The values come from
`armotypes.RiskFactor` in armoapi-go.

Name filters per tool, and the backend field each one is sent as:

| Tool | Parameter: backend field | Note |
|---|---|---|
| `query_risks` | `category`: `category`, `cluster`: `cluster`, `namespace`: `namespace` | A risk is listed when it affects a resource in that cluster or namespace, and its affected counts then cover only those resources. |
| `query_images` | `registry`, `cluster`, `namespace` | |
| `list_inventory` | `kind`, `cluster`, `namespace`, `provider` | The backend ignores a filter key it does not know and returns every row, so `test/contract` checks each key with a name no account has. |
| `query_attack_chains` | `cluster`: `clusterName`, `namespace`: `namespace` | `namespace` is the namespace of the chain's entry workload. |
| `query_cloud_compliance` | `framework`: `frameworkName` | The row field `name` is a 500 as a filter. |

`list_repositories` has no filters yet: the dev account has no repositories, so no field
could be checked.

## Sort

List tools that sort take a `sort` parameter: one key, optionally followed by `:asc` or
`:desc`. Each key has its own default direction (worst, most or newest first for counts,
scores and times; A to Z for names). An unknown key or direction fails before any backend
call, with the list of keys; so does a colon with no direction (`severity:`). Every order
ends in a tie-breaker field, ascending, so pages do not repeat or skip rows.

The backend applies `orderBy` only when the page size is more than 1. A sorted call with
`page_size` 1 is read as the two-row page that holds the requested row, and the other row
is dropped (`armo.Client.List`), so it still returns the top row of the order.

| Tool | Keys (default first) | Sent as `orderBy` (default) |
|---|---|---|
| `query_vulnerabilities` | severity, epss, name | `severityScore:desc,epssInfo.epss:desc,id:asc` |
| `query_risks` | severity, resources, updated, name | `severity:desc,affectedResourcesCount:desc,securityRiskID:asc`; the backend ranks severity (Critical first), not by text |
| `query_images` | critical, high, workloads, scanned, name | `criticalCount:desc,highCount:desc,digest:asc` |
| `list_inventory` | cluster, namespace, name, kind | `cluster:asc,namespace:asc,workloadName:asc,kind:asc`; no ID sorts here (`resourceHash` is a 500), so cluster, namespace, name and kind, which together name a row, break ties |
| `query_posture` | failed, severity (`baseScore`), score (`complianceScore`), name | `failedResourcesCount:desc,id:asc` |
| `query_incidents` | created | `creationTimestamp:desc,guid:asc`; severity and status are not offered, because MongoDB orders them by letters |
| `list_cloud_accounts` | failed, critical, name | `failedResources:desc,cloudAccountGUID:asc` |

No sort on:

- `query_attack_chains` and `query_cloud_compliance`: the backend answers 500 to any `orderBy`.
- `query_cloud_posture`: a sorted read took 12 s (failed resources) to 46 s (severity) on
  dev over the unscoped table; to measure with the report scope in PR 5 (speed).
- `query_workload_vulnerabilities`: it pages over workloads and sorts each workload's CVEs itself.
- `list_repositories`, `list_accounts`: no data to check on dev, or a short list.

The backend checks sort fields: an unknown one is a 500 on most endpoints, and
`workloadsCount` on the vulnerability list returned zero rows. Every order a tool can send
is in `sortChecks` in `test/contract`.

## Scope the server always applies

| Tool | Always sent | Why |
|---|---|---|
| `query_posture` | `isLastScan: "1"` | The backend keeps every past scan. Without it the result mixes history into the current posture (measured on a dev account: about 26 times more rows than the latest scans hold). |
| `query_cloud_posture` | the latest report of every cloud account, unless `report_guid` is given | Same reason; also the only scope the backend serves quickly. |
| `query_attack_chains` | `page_size` default 10, max 25 | The backend computes each chain on request, about 0.25 s per row; 100 rows pass the 30 s timeout. |
| `query_incidents` | a time window on `creationTimestamp`, sent as the body's `since` and `until` (RFC 3339); the last 7 days unless the caller gives `last`, `since` or `until` | An account can hold tens of thousands of incidents (62,371 on a dev account). Reading all of them took 11.9 s cold and 2.9 s warm; a one-day window took 0.9 s. When the default applies, the result's `note` says so and gives the start time. Rows are sorted newest first unless `sort` says otherwise. |

### Status and order on `query_posture`

- `status` filters on `statusText`, the lower-case word (`failed`, `passed`, `skipped`,
  `error`). The row's `status` is a number (1 passed, 3 failed, 4 skipped, 6 error), so the
  summary shows `statusText` instead, plus `subStatusText`.
- There is no `excluded` or `irrelevant` status: the backend stores those controls as
  `passed` and keeps the reason in `subStatusText` (`w/exceptions`, `irrelevant`, ...).
- By default rows come sorted by `failedResourcesCount` descending, then `id`. Only a failed
  control has failed resources, so failed controls come first, worst first. The backend's
  own default is the report time, which put skipped controls first.

`query_incidents` filters on and shows `status`, the triage state a user sees (`Open`, `Investigating`,
`Dismissed`, `Resolved`). `attributes.incidentStatus` is an internal processing state and is
not in the summary.

Three summaries follow what the backend returns:

| Tool | Summary | Why |
|---|---|---|
| `query_vulnerabilities` | includes `componentInfo.name` and `componentInfo.version` | The backend returns one row per CVE and package. Without the package, two rows of one CVE look the same. |
| `query_incidents` | includes `incidentSeverity`, `descriptiveName`, `creationTimestamp` (the time the window filters on) and the workload (`workloadNamespace`, `workloadName`, `workloadKind`); leaves out `kind`, `signature` and `incidentCategory` | On live data they hold only empty values (`incidentCategory` on every incident of the dev account, so there is no category filter either). |
| `query_attack_chains` | `attackChainID` identifies a chain; `guid` is left out | The backend fills `guid` with the account's ID, the same on every row. |

`fields` or `full` still return any of the fields left out.

## Empty results

An empty page always says why, in the result's `note`:

| Case | Note | Cost |
|---|---|---|
| The page is past the end | The total, and the number of the last page. | None: the backend returns the total with the empty page. |
| Filters match nothing | How many items exist without the caller's filters (the scope above still applies). | One more backend call of one row. |
| Filters match nothing and nothing exists without them | The account has no data of this kind. | Same call. |
| No filters and no rows | No note: the empty result is the answer. | None. |

### Names the account does not have

When filters match nothing and data exists without them, the server checks each name the
caller filtered on and adds to the note, for each one the account does not have, the names
it has: `This account has no cluster named "prod-us"; its cluster values are: prod-eu, staging`.

| Tool | Parameter | Lookup |
|---|---|---|
| `query_vulnerabilities`, `query_workload_vulnerabilities` | `cluster`, `namespace` | `POST /uniqueValues/vulnerability_v2/workload` |
| `query_posture` | `framework` | `POST /uniqueValues/posture/controls`, latest scan only |

- Cost: one more backend call per name parameter the caller set, only on an empty filtered result.
- The lookup is best effort. If it fails, the plain note is returned. A caller signed in with
  OAuth gets the names only once the backend's MCP allow-list has the two lookup routes;
  until then the lookup is refused and the note stays as it was.
- The lookup asks for 100 values. A list that long may be cut short, so the server then says
  nothing: a name missing from a partial list may still exist.
- The note lists at most 30 names and says how many more there are.
- Not covered: `workload` (an account has too many workload names for one list).
- Two parameters get a fixed sentence instead of a lookup, whenever the caller set them
  and the filters matched nothing. It costs no backend call and does not say the value is
  wrong:
  - `kind` on the CVE tools: example kinds (Deployment, StatefulSet, DaemonSet, CronJob,
    Job, Pod). Any Kubernetes kind is valid, custom ones included, so `kind` is not a
    fixed list and an unknown one is not an error.
  - `framework` on `query_cloud_posture`: points to `query_cloud_compliance`, which
    returns the cloud framework names the account has (the backend's lookup for that
    field answers 400). `framework` on `query_cloud_compliance` gives the same pointer.
  - `cluster` and `namespace` on `query_risks`, `query_images`, `list_inventory` and
    `query_attack_chains`: points to `list_inventory`. Their backend lookups are not on
    the MCP allow-list.

## Errors

A failed backend call reaches the assistant as a sentence that says what to change. The
text never includes the request URL, which carries the account GUID. This holds for a
cancelled call too. The server log keeps the underlying cause in a `cause` field, also
when a tool adds its own context to the error (`query_workload_vulnerabilities` names the
workload).

| Backend answer | What the assistant is told |
|---|---|
| 400 | A filter or paging value is not accepted: check the values or use fewer filters. |
| 401 | The sign-in or access key is invalid or expired: reconnect, then retry. |
| 402 | The account's trial has ended, or the account is blocked or limited by its plan: the arguments are not the problem; pass another account or contact ARMO. |
| 403 | This user or key may not read this data in this account: do not retry as is. |
| 404 | This data is not served here: retrying will not help. |
| 429 | Rate limited: wait a few seconds, retry with fewer calls. |
| 5xx | A failure on ARMO's side: retry once, then ask for less. |
| No answer in 30 s | Ask for less (smaller `page_size`, more filters), then retry. |
| Circuit breaker open | Wait 30 seconds, then retry. |

## Where it lives

- `internal/contract`: the table of values, one `Enum` per backend field, and the
  `Normalize` function every tool calls.
- `internal/contract`: also `Name`, for names in any letter case, and `ExactName`, for
  the endpoints where that does not work.
- `internal/tools/window.go`: the time window of `query_incidents` (`parseWindow`).
- `internal/tools/sort.go`: the sort keys of each tool (`sortSpec`).
- `internal/tools/project.go`: the field check, shared by every tool that takes `fields`.
- `internal/tools/hints.go`: the notes on empty pages.
- `internal/tools/names.go`: the check of names the account does not have.
- `internal/armo/client.go` (`statusError`, `callError`): the error wording.
- `test/contract`: tests that run the table against a live backend (`make contract-test`).
  They fail when the backend's values drift from the table. See `test/contract/README.md`.

## Adding a filter

1. Find the exact values on the backend and add an `Enum` to `internal/contract`.
2. Normalize the input in the tool before building the filter; return the error as is.
3. Add the enum to `enumChecks` in `test/contract` and run `make contract-test`.

A name filter goes through `nameFilters` in the tool, and the endpoint is added to
`nameChecks` in `test/contract`: the case-insensitive flag does not work on every endpoint
(not on `/runtime/incidents`), so measure before relying on it.

A yes/no filter stays a boolean in the tool's input and is translated in code, as
`in_use` and `exploitable` are. Do not expose the backend's own yes/no text.
