package tools

import (
	"encoding/json"
	"fmt"
)

const (
	// defaultMaxResponseBytes is the size budget of one tool result, as JSON.
	// An assistant reads every byte of a result into its context, so a result
	// of a few hundred KB crowds out the conversation or is cut off by the client.
	defaultMaxResponseBytes = 60 * 1024
	// responseOverheadBytes is kept back for everything that is not an item:
	// the counters, the account and the note.
	responseOverheadBytes = 1024
)

// fitBudget drops trailing items until the result fits max bytes of JSON, and
// says so in the note: how many items were kept and how to get the rest. Items
// are dropped whole and in order, so what is left is the start of the page.
//
// One item that is over the budget on its own is an error: an empty page would
// read as "nothing found".
func fitBudget(out QueryResult, max int) (QueryResult, error) {
	return fitBudgetAdvising(out, max, "")
}

// fitBudgetAdvising is fitBudget for a tool whose page_size does not count
// items: advice replaces the default "how to get the rest".
func fitBudgetAdvising(out QueryResult, max int, advice string) (QueryResult, error) {
	if max <= 0 {
		max = defaultMaxResponseBytes
	}
	room := max - responseOverheadBytes
	used, keep := 0, 0
	for _, it := range out.Items {
		b, err := json.Marshal(it)
		if err != nil {
			return QueryResult{}, err
		}
		// One more byte for the comma between items.
		if used+len(b)+1 > room {
			if keep == 0 {
				return QueryResult{}, fmt.Errorf("the first record alone is %d KB, over the %d KB response limit: ask for specific fields instead of whole records", len(b)/1024+1, max/1024)
			}
			break
		}
		used += len(b) + 1
		keep++
	}
	if keep == len(out.Items) {
		return out, nil
	}
	if advice == "" {
		advice = fmt.Sprintf("call again with page_size %d or less and keep paging, ask for fewer fields, or add filters", keep)
		if out.Page > 1 && out.PageSize > 0 {
			// A smaller page_size moves the page borders, so the same page number
			// would return items the caller already has.
			next := (out.Page-1)*out.PageSize + keep + 1
			advice = fmt.Sprintf("use a page_size of %d or less and the page that holds item %d of the full result, the first one missing (page = item number divided by page_size, rounded up; the page number changes with page_size), ask for fewer fields, or add filters", keep, next)
		}
	}
	note := fmt.Sprintf("response cut to the %d KB size limit: only the first %d of the %d items on this page are returned. To get the rest, %s",
		max/1024, keep, len(out.Items), advice)
	if out.Note != "" {
		note += "; " + out.Note
	}
	out.Items = out.Items[:keep]
	out.Count = keep
	out.Note = note
	return out, nil
}
