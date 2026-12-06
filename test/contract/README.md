# armo-mcp backend contract tests

`internal/contract` is the table of the exact text the ARMO backend matches on
(for example severity is `Critical` for CVEs and `critical` for cloud controls).
The backend does not reject a value it does not know; it returns 200 with zero
rows. If the backend changes a value, the tools that filter on it would start to
answer "nothing found" with no error. These tests catch that.

They call the **backend** directly (not a deployed armo-mcp), read-only, with an
access key. Isolated behind the `contracttest` build tag, so they never run in
`go test ./...`.

## Run

    export ARMOMCP_CONTRACT_BASE_URL="<backend API host>"
    export ARMOMCP_CONTRACT_GUID="<test-tenant-customerGUID>"
    export ARMOMCP_CONTRACT_KEY="<test-tenant-access-key>"
    make contract-test    # or: go test -tags contracttest ./test/contract/... -v -count=1

With the env vars unset, the tests SKIP (green).

## What they assert

- Every value in each enum of `internal/contract` is accepted by its endpoint, and at
  least one of them matches rows when the endpoint has any.
- No row carries a value the table lacks (sampled from the first page).
- A wrong-case value still matches nothing (or fails, on cloud controls): the reason
  the table exists.
- `/runtime/incidents` filters on `incidentSeverity`; the name `severity` matches nothing.
- CVE IDs are stored upper case and `/vulnerability_v2` workload kinds lower case.
- A name sent through `contract.Name` in another letter case matches the same rows as the
  stored name, on every endpoint whose tool uses it (`nameChecks`).
- `isLastScan: "1"` on `/posture/controls` selects some rows and never more than all.
- The `uniqueValues` lookups behind the "no such name" note list every cluster, namespace
  and framework name the list rows carry.
- Incident rows carry a top-level `status`.
- `query_posture`'s order (`failedResourcesCount:desc,id:asc`) puts failed controls first.
- `/runtime/incidents` reads the body's `since`/`until` (RFC 3339) on `creationTimestamp`:
  a 7-day window holds only rows created in it, and a future window matches nothing.
- `clusterName` and `workloadNamespace` taken from an incident row
  select that row when sent as stored.
- The filters of `query_risks`, `query_images`, `query_attack_chains` and `list_inventory`
  whose rows hold no stored value under the filter name (`filterApplies`) match rows for a
  value in another letter case, and nothing for a name no account has. The last part
  catches a filter key the backend ignores (inventory returns every row for one).
- Every `orderBy` a tool can send (`sortChecks`, copied from `internal/tools/sort.go`) is
  accepted and keeps the row count, within 5% for data that moves between calls.
- Workload rows carry `severityStats` (distinct CVEs per severity), and the vulnerability list sorts worst first on `severityScore`. The per-workload summary depends on both.

A check with no data to work on skips. Use an account that has CVE findings,
incidents, risks and at least one scanned cloud account.

## When a test fails

The backend's contract changed. Update `internal/contract` to the new text in the same
change as the test, and check the tools that use the value.

## Credentials

Use a dedicated **read-only test tenant**. Never commit credentials.
