# Response size limit and the per-workload vulnerability summary

Why every tool result has a size limit, what happens at the limit, and what
`query_workload_vulnerabilities` returns by default.

## The problem

An assistant reads every byte of a tool result into its context. A result of a few hundred
KB crowds out the conversation, or the client cuts it off without saying so. The default
call of `query_workload_vulnerabilities` was that large: one row per workload and CVE, for
ten workloads.

## The limit

One tool result is at most 60 KB of JSON. The limit is applied in one place,
`Server.call`, so it holds for every tool.

| Case | What the caller gets |
|---|---|
| The result fits | The result, unchanged. |
| The result is over the limit | The first items that fit, in order. `count` is the number returned. The `note` says how many items of the page were returned and how to get the rest: a smaller `page_size`, fewer `fields`, or more filters. On a page after the first it also names the first missing item of the full result, because a smaller `page_size` moves the page borders and the same page number would repeat items. `total` and `page_size` stay as requested. |
| The first item alone is over the limit | An error that says to ask for specific fields. An empty page would read as "nothing found". |

Items are dropped whole, never cut in the middle. A cut result is cached like any other.

The limit is on the result as JSON. The MCP SDK sends a structured result twice, as
structured content and as text for clients that read only text, so the message on the wire
is about twice that. A client gives the model one of the two.

`Server.MaxResponseBytes` overrides the limit (tests use it); zero means the default.

## query_workload_vulnerabilities

By default the tool returns one row per workload:

| Field | Meaning | Source |
|---|---|---|
| `cluster`, `namespace`, `kind`, `workload` | The workload. | The workload list row. |
| `cves_by_severity` | Distinct CVEs of the workload per severity. Not affected by the CVE filters. | `severityStats` on the workload list row: the backend's own count, so it is exact however many CVEs there are. |
| `matching_findings` | How many findings match the CVE filters (`severity`, `cve`, `in_use`, `exploitable`). A finding is one CVE in one package, so a CVE in three packages is three findings. | The total of the per-workload vulnerability query. |
| `top_cves` | The 5 worst distinct CVEs that match the filters, by severity and then EPSS. | The first 30 findings of that query, sorted worst first. When the same CVEs repeat in many packages, those 30 can hold fewer than 5 CVEs although more match; the row then has a `top_cves_note` that says so. |

`all_cves: true`, or any `fields`, returns one row per workload and CVE instead, worst
first, read from up to 100 findings per workload. That is the large shape, so the size
limit applies to it often. Its note says to set `workload`, narrow with `severity` or
`cve`, or lower `page_size`; `page_size` counts workloads in this tool, so the note does
not offer one in rows.

Measured on a dev account, default call: about 390 KB on the wire before, under 20 KB now.

## Where it lives

- `internal/tools/budget.go`: `fitBudget`, called from `Server.call`.
- `internal/tools/workloadvulns.go`: `workloadSummary` and the two notes.
- `test/contract`: `TestWorkloadRowsCarryCVEsPerSeverity` checks that the workload row still
  carries `severityStats` and that the vulnerability list still sorts worst first.
