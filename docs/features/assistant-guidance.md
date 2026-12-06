# Assistant guidance: instructions, titles and read-only marks

What the server tells an assistant before the first tool call, and why.

## The problem

An assistant picks a tool from its name, description and input schema alone. Before
this change the server sent no instructions, no titles and no annotations, and every
description started with "Query the caller's ARMO ...". The assistant had no map of how
CVEs, risks, attack chains and posture relate, and no way to tell which tool answers
"what should I fix first". The Claude and OpenAI connector directories also ask a
read-only server to mark every tool as read-only and give it a title.

The tool metadata was also large: `tools/list` was 27 KB, and clients load all of it into
the model's context before the first question.

## What the server sends

| Where | What | Code |
|---|---|---|
| `initialize` result, `instructions` | The domain map, which tool for which question, the filter and sort rules shared by every tool, how results relate (a workload name from `list_inventory` or `query_workload_vulnerabilities` feeds the `workload` filter of `query_vulnerabilities`), how to read `total`, `note` and `fields`, the fix fields of a CVE, and the `console_url` on rows ([fix info and console links](fix-info-and-console-links.md)). | `tools.Instructions`, passed as `mcp.ServerOptions.Instructions` in `cmd/armo-mcp/main.go` (stdio and HTTP) |
| Each tool, `title` and `annotations.title` | A short display name, for example "Query runtime incidents". Both fields are set: newer clients read `title`, older ones `annotations.title`. | `readOnlyTool` in `internal/tools/guidance.go` |
| Each tool, `annotations` | `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`. Every tool only reads the caller's own ARMO data. | `toolAnnotations` |
| Each tool, `description` | Starts with "Answers:" and the questions the tool answers, then what is specific to it (paging over workloads, slow rows). What applies to every tool lives in the instructions instead. | `Server.Register` in `internal/tools/server.go` |
| Each tool, `outputSchema` | The `QueryResult` schema without descriptions. The SDK still validates every result against it. | `queryResultSchema` |

The `armo://cheatsheets/fields` resource is unchanged. It still lists every filter value; the
instructions point at behavior, not at values.

## Limits, enforced by tests

`internal/tools/guidance_test.go`:

- `Instructions` is at most 4,000 characters (`maxInstructionsLen`); some clients cut longer text.
- `Instructions` names every registered tool, so a new tool can't be added without a place in the map.
- Every tool has a title, the four annotations above, and a description.
- `tools/list` is at most 25,000 bytes (`maxToolsListBytes`), and no output schema carries descriptions. It was 24,000 until the sort and filter parameters were added (21 parameters; their names and types alone take about 1 KB).

## Size of tools/list

Measured with the in-memory client, 13 tools.

| | Bytes |
|---|---|
| Before (v0.1.5) | 27,119 |
| After PR 1 | 22,451 |
| After sort and filters (PR 3) | 24,816 |

Where the bytes went: the output schema, the same for all 13 tools, was 943 bytes per tool
(12.3 KB in all). MCP has no way to share one schema across tools, so the descriptions were
dropped from it instead (516 bytes per tool). The parameters shared by every tool
(`account`, `page`, `fields`, `full`) got shorter descriptions. Titles and annotations add
about 1.7 KB back.

The rest, about 10.7 KB, is the input schemas. The longest parameter notes, such as
`in_use` being account-wide and what `all_cves` returns, prevent wrong answers and were
kept as they are. The plan's 12 KB target would need dropping them or the output schema,
which costs more than the bytes save.

## Go SDK

The server uses `github.com/modelcontextprotocol/go-sdk` v1.9.0. v1.8.0 already negotiated
the 2026-07-28 protocol; v1.9.0 adds hardening. One visible change: the Go client decodes
numbers in `structuredContent` as `json.Number`, which only affects Go tests that read
results back. The JSON on the wire is the same.
