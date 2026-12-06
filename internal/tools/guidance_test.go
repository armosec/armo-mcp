package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// maxToolsListBytes guards the size of tools/list: clients load every tool's
// metadata into the model's context before the first question. It was 24,000
// until the sort and filter parameters of SUB-10493 PR 3: 21 parameters whose
// names and types alone take about 1 KB, after their descriptions were cut to a
// few words and the rules they share moved to Instructions.
const maxToolsListBytes = 25000

func listTools(t *testing.T) *mcp.ListToolsResult {
	t.Helper()
	ctx := context.Background()
	m := mcp.NewServer(&mcp.Implementation{Name: "armo-mcp", Version: "test"}, &mcp.ServerOptions{Instructions: Instructions})
	(&Server{}).Register(m)
	ct, st := mcp.NewInMemoryTransports()
	if _, err := m.Connect(ctx, st, nil); err != nil {
		t.Fatalf("server connect: %v", err)
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	if got := session.InitializeResult().Instructions; got != Instructions {
		t.Errorf("initialize did not carry the server instructions (got %d chars)", len(got))
	}
	res, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	return res
}

func TestInstructionsFitTheLimit(t *testing.T) {
	if n := len(Instructions); n > maxInstructionsLen {
		t.Errorf("Instructions is %d characters, limit %d", n, maxInstructionsLen)
	}
}

// Every tool the server registers must be named in the instructions, so the
// domain map never falls behind the tool list.
func TestInstructionsNameEveryTool(t *testing.T) {
	for _, tool := range listTools(t).Tools {
		if !strings.Contains(Instructions, tool.Name) {
			t.Errorf("Instructions does not mention %s", tool.Name)
		}
	}
}

// Directories (Claude, OpenAI) require a title and read-only annotations on
// every tool of a read-only server.
func TestEveryToolIsMarkedReadOnly(t *testing.T) {
	res := listTools(t)
	if len(res.Tools) != 13 {
		t.Errorf("got %d tools, want 13", len(res.Tools))
	}
	for _, tool := range res.Tools {
		a := tool.Annotations
		switch {
		case tool.Title == "":
			t.Errorf("%s has no title", tool.Name)
		case a == nil:
			t.Errorf("%s has no annotations", tool.Name)
		case a.Title != tool.Title:
			t.Errorf("%s: annotations.title %q differs from title %q", tool.Name, a.Title, tool.Title)
		case !a.ReadOnlyHint, !a.IdempotentHint:
			t.Errorf("%s: readOnlyHint and idempotentHint must be true", tool.Name)
		case a.DestructiveHint == nil || *a.DestructiveHint:
			t.Errorf("%s: destructiveHint must be false", tool.Name)
		case a.OpenWorldHint == nil || *a.OpenWorldHint:
			t.Errorf("%s: openWorldHint must be false", tool.Name)
		}
		if tool.Description == "" {
			t.Errorf("%s has no description", tool.Name)
		}
	}
}

func TestToolsListSize(t *testing.T) {
	res := listTools(t)
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > maxToolsListBytes {
		t.Errorf("tools/list is %d bytes, limit %d", len(b), maxToolsListBytes)
	}
	for _, tool := range res.Tools {
		out, _ := json.Marshal(tool.OutputSchema)
		if strings.Contains(string(out), `"description"`) {
			t.Errorf("%s: output schema should carry no descriptions: %s", tool.Name, out)
		}
		if !strings.Contains(string(out), `"items"`) || !strings.Contains(string(out), `"total"`) {
			t.Errorf("%s: output schema lost the QueryResult fields: %s", tool.Name, out)
		}
	}
}
