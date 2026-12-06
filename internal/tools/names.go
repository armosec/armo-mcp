package tools

import (
	"context"
	"fmt"
	"strings"

	"github.com/armosec/armo-mcp/internal/armo"
	"github.com/armosec/armo-mcp/internal/contract"
)

// nameFilters adds each non-empty name to f under its backend filter name,
// matched in any letter case. params maps the tool parameter to its backend
// filter name and value.
func nameFilters(f map[string]any, params map[string][2]string) error {
	for param, kv := range params {
		v, err := contract.Name(param, kv[1])
		if err != nil {
			return err
		}
		if v != "" {
			f[kv[0]] = v
		}
	}
	return nil
}

// nameCheck says where the backend lists the names one tool parameter can take.
type nameCheck struct {
	// Param is the tool parameter and Value what the caller sent for it.
	Param, Value string
	// Path is the backend uniqueValues route and Field the backend field to list.
	Path, Field string
	// Base is the filter the tool always sends (for example the latest posture scan).
	Base map[string]any
	// Hint is used when the backend cannot list the names (Path is empty): a
	// fixed sentence saying what the parameter takes or where its values are.
	Hint string
}

// maxNamesInNote caps how many valid names one note lists.
const maxNamesInNote = 30

// unknownNames names each caller-given name the account does not have and lists
// the ones it has, so an assistant can correct a misspelled cluster or framework
// without another call. It runs only after a filtered query matched nothing.
//
// It is best effort, one backend call per name parameter the caller set: a
// failed lookup, or a list long enough that the backend may have cut it short,
// says nothing, because "not in a partial list" does not mean "does not exist".
func (s *Server) unknownNames(ctx context.Context, ident armo.Identity, checks []nameCheck) string {
	var notes []string
	for _, c := range checks {
		var asked []string
		for _, p := range strings.Split(c.Value, ",") {
			if p = strings.TrimSpace(p); p != "" {
				asked = append(asked, p)
			}
		}
		if len(asked) == 0 {
			continue
		}
		if c.Path == "" {
			// Nothing to look up, so the hint does not claim the value is wrong.
			if c.Hint != "" {
				notes = append(notes, c.Hint)
			}
			continue
		}
		var base []map[string]any
		if len(c.Base) > 0 {
			base = []map[string]any{c.Base}
		}
		have, err := s.Client.UniqueValues(ctx, ident, c.Path, c.Field, base)
		if err != nil || len(have) == 0 || len(have) >= armo.UniqueValuesPage {
			continue
		}
		var missing []string
		for _, a := range asked {
			if !containsFold(have, a) {
				missing = append(missing, fmt.Sprintf("%q", a))
			}
		}
		if len(missing) == 0 {
			continue
		}
		shown, more := have, ""
		if len(shown) > maxNamesInNote {
			more = fmt.Sprintf(" and %d more", len(shown)-maxNamesInNote)
			shown = shown[:maxNamesInNote]
		}
		notes = append(notes, fmt.Sprintf("This account has no %s named %s; its %s values are: %s%s",
			c.Param, strings.Join(missing, ", "), c.Param, strings.Join(shown, ", "), more))
	}
	return strings.Join(notes, ". ")
}

func containsFold(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

// vulnNameChecks are the name parameters of the two vulnerability tools the
// backend can list. Workload names are left out: an account has too many for
// one list to hold them all. kind gets a fixed hint: any Kubernetes kind is
// valid, so it cannot be an enum, and the backend does not list it for MCP.
func vulnNameChecks(cluster, namespace, kind string) []nameCheck {
	const path = "/uniqueValues/vulnerability_v2/workload"
	return []nameCheck{
		{Param: "cluster", Value: cluster, Path: path, Field: "cluster"},
		{Param: "namespace", Value: namespace, Path: path, Field: "namespace"},
		{Param: "kind", Value: kind, Hint: "kind takes a Kubernetes workload kind, for example Deployment, StatefulSet, DaemonSet, CronJob, Job or Pod"},
	}
}

// scopeNameChecks are the cluster and namespace parameters of tools whose
// backend route cannot list names for the MCP. They get a fixed hint saying
// where the names are, instead of a list.
func scopeNameChecks(cluster, namespace string) []nameCheck {
	const hint = "cluster and namespace names are listed by list_inventory"
	if cluster != "" {
		return []nameCheck{{Param: "cluster", Value: cluster, Hint: hint}}
	}
	return []nameCheck{{Param: "namespace", Value: namespace, Hint: hint}}
}
