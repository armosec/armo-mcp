# Filter values and field selection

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
| Severity, provider (closed sets) | Accepts any letter case, sends the backend's exact text. Several values separated by commas match any of them. A value outside the set, or a value made only of commas, fails before any backend call, with the list of valid values. |
| CVE ID (`cve`) | A `CVE-...` ID is sent upper case. Other IDs are sent as given. |
| Workload kind (`kind`) on the CVE tools | Sent lower case. |
| `fields` | If none of the requested fields exists on any returned record, the call fails and lists the fields the records have. If only some are missing, the rows are returned with a `note` naming them. A page with no rows is not checked. `query_workload_vulnerabilities` applies the same rule across all workloads of the page: a field is missing only when no finding of any workload has it. |
| Names (cluster, namespace, workload, framework) | Sent as given: they must match exactly, including letter case. |

The valid values per tool:

| Tool | Parameter | Values |
|---|---|---|
| `query_vulnerabilities`, `query_workload_vulnerabilities` | `severity` | Critical, High, Medium, Low, Negligible, Unknown |
| `query_incidents`, `query_risks` | `severity` | Critical, High, Medium, Low |
| `query_cloud_posture` | `severity` | critical, high, medium, low, info, none |
| `list_cloud_accounts` | `provider` | aws, azure, gcp |

## Where it lives

- `internal/contract`: the table of values, one `Enum` per backend field, and the
  `Normalize` function every tool calls.
- `internal/tools/project.go`: the field check, shared by every tool that takes `fields`.
- `test/contract`: tests that run the table against a live backend (`make contract-test`).
  They fail when the backend's values drift from the table. See `test/contract/README.md`.

## Adding a filter

1. Find the exact values on the backend and add an `Enum` to `internal/contract`.
2. Normalize the input in the tool before building the filter; return the error as is.
3. Add the enum to `enumChecks` in `test/contract` and run `make contract-test`.

A yes/no filter stays a boolean in the tool's input and is translated in code, as
`in_use` and `exploitable` are. Do not expose the backend's own yes/no text.
