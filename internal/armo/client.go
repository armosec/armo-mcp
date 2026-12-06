package armo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sony/gobreaker"
)

// callerError is an error whose text is written for the assistant that made the
// call: it says what happened and what to change. The cause stays reachable
// through errors.Is and errors.Unwrap (for the breaker, metrics and logs) but
// is kept out of the text, because a transport error quotes the request URL.
type callerError struct {
	msg   string
	cause error
}

func (e *callerError) Error() string { return e.msg }
func (e *callerError) Unwrap() error { return e.cause }

// Cause returns what is behind a worded error, wherever it sits in err's chain:
// the transport or backend failure that operators need and the caller does not.
// It returns nil when err holds no worded error.
func Cause(err error) error {
	var worded *callerError
	if errors.As(err, &worded) {
		return worded.cause
	}
	return nil
}

// errBackendStatus marks 5xx responses. It is not exempt from the breaker.
var errBackendStatus = errors.New("backend error")

// errAuthFailure marks 401/403 responses. It is wrapped (not returned bare) so
// that the breaker's IsSuccessful hook can identify auth failures via
// errors.Is and avoid counting them as circuit-breaker failures — an
// unauthorized/forbidden response is a client-credential problem, not a sign
// that the backend itself is unhealthy.
var errAuthFailure = errors.New("unauthorized")

// errClientRequest marks other 4xx responses (e.g. 400/404/429). Like auth
// failures, these stem from the request itself rather than backend health, so
// they are wrapped to keep them from tripping the breaker — otherwise a single
// caller sending bad requests could open the shared per-instance breaker for
// every tenant.
var errClientRequest = errors.New("client request error")

// ErrBackendUnavailable is returned when the circuit breaker is open (or
// half-open and throttling): the backend is being given time to recover, so
// the request is short-circuited rather than attempted. Callers can detect
// this via errors.Is without matching on error strings.
var ErrBackendUnavailable = errors.New("backend unavailable")

// ErrDisabledForAccount is returned when an account administrator has turned
// MCP access off for the account. Its message is shown to the user as is.
var ErrDisabledForAccount = errors.New("MCP access is turned off for this account by an administrator")

type Client struct {
	baseURL string
	http    *http.Client
	breaker *gobreaker.CircuitBreaker
}

func New(baseURL string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	breaker := gobreaker.NewCircuitBreaker(gobreaker.Settings{
		Name: "cadashboardbe",
		ReadyToTrip: func(c gobreaker.Counts) bool {
			return c.ConsecutiveFailures >= 5
		},
		Timeout: 30 * time.Second,
		IsSuccessful: func(err error) bool {
			// Only transport errors and 5xx responses indicate an unhealthy
			// backend and should trip the breaker. A success, an auth failure
			// (401/403) or any other 4xx client-request error must not.
			return err == nil || errors.Is(err, errAuthFailure) || errors.Is(err, ErrDisabledForAccount) ||
				errors.Is(err, errClientRequest)
		},
	})
	return &Client{baseURL: baseURL, http: httpClient, breaker: breaker}
}

func (c *Client) resolveURL(path, customerGUID string) (string, error) {
	base := c.baseURL
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "https://" + base
	}
	hostPart := strings.TrimPrefix(strings.TrimPrefix(base, "https://"), "http://")
	if !strings.Contains(hostPart, "/api/v") {
		base = strings.TrimRight(base, "/") + "/api/v1"
	}
	base = strings.TrimRight(base, "/")
	u, err := url.Parse(base + path)
	if err != nil {
		return "", err
	}
	if customerGUID != "" {
		q := u.Query()
		q.Set("customerGUID", customerGUID)
		u.RawQuery = q.Encode()
	}
	return u.String(), nil
}

func (c *Client) List(ctx context.Context, ident Identity, req ListRequest) (*ListResponse, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
	}

	// The backend applies orderBy only when pageSize is more than 1. A sorted
	// one-row page is read as the two-row page that holds that row, so page_size 1
	// still returns the top row of the requested order.
	if req.PageSize == 1 {
		if _, sorted := req.Extra["orderBy"]; sorted {
			two := req
			two.PageSize, two.PageNum = 2, req.PageNum/2
			resp, err := c.List(ctx, ident, two)
			if err != nil {
				return nil, err
			}
			if i := req.PageNum % 2; i < len(resp.Items) {
				resp.Items = resp.Items[i : i+1]
			} else {
				resp.Items = nil
			}
			return resp, nil
		}
	}

	// ListRequest.PageNum is 0-based, the backend's pageNum is 1-based: it serves pageNum 0 and 1
	// as the same first page, so sending the raw value repeats page 1 as page 2.
	body := map[string]any{"pageNum": req.PageNum + 1, "pageSize": req.PageSize}
	if len(req.InnerFilters) > 0 {
		body["innerFilters"] = req.InnerFilters
	}
	for k, v := range req.Extra {
		if k != "pageNum" && k != "pageSize" && k != "innerFilters" {
			body[k] = v
		}
	}
	out := &ListResponse{}
	err := c.post(ctx, ident, req.Path, body, func(r io.Reader) error {
		var env struct {
			Response json.RawMessage `json:"response"`
			Total    *struct {
				Value int `json:"value"`
			} `json:"total"`
			Cursor string `json:"cursor"`
		}
		if err := json.NewDecoder(r).Decode(&env); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
		out.Cursor = env.Cursor
		if env.Total != nil {
			out.Total = env.Total.Value
		}
		if req.ResponseKey == "" {
			if len(env.Response) > 0 {
				if err := json.Unmarshal(env.Response, &out.Items); err != nil {
					return fmt.Errorf("decode response array: %w", err)
				}
			}
		} else if len(env.Response) > 0 {
			var nested map[string]json.RawMessage
			if err := json.Unmarshal(env.Response, &nested); err != nil {
				return fmt.Errorf("decode nested response object: %w", err)
			}
			if arr := nested[req.ResponseKey]; len(arr) > 0 {
				if err := json.Unmarshal(arr, &out.Items); err != nil {
					return fmt.Errorf("decode nested array %q: %w", req.ResponseKey, err)
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// UniqueValuesPage is how many values UniqueValues asks for. A result of this
// length may be cut short.
const UniqueValuesPage = 100

// UniqueValues returns the distinct values one field has on a backend list,
// from POST /uniqueValues/<domain>. innerFilters narrows the rows looked at.
// The backend caps the list on its side; the order is the backend's.
func (c *Client) UniqueValues(ctx context.Context, ident Identity, path, field string, innerFilters []map[string]any) ([]string, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
	}
	body := map[string]any{"fields": map[string]string{field: ""}, "pageNum": 1, "pageSize": UniqueValuesPage}
	if len(innerFilters) > 0 {
		body["innerFilters"] = innerFilters
	}
	var values []string
	err := c.post(ctx, ident, path, body, func(r io.Reader) error {
		var env struct {
			Fields map[string][]string `json:"fields"`
		}
		if err := json.NewDecoder(r).Decode(&env); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
		values = env.Fields[field]
		return nil
	})
	if err != nil {
		return nil, err
	}
	return values, nil
}

// post sends one JSON POST through the circuit breaker and hands a 2xx body to decode.
func (c *Client) post(ctx context.Context, ident Identity, path string, body any, decode func(io.Reader) error) error {
	buf, err := json.Marshal(body)
	if err != nil {
		return err
	}
	fullURL, err := c.resolveURL(path, ident.CustomerGUID)
	if err != nil {
		return err
	}
	_, err = c.breaker.Execute(func() (any, error) {
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, fullURL, bytes.NewReader(buf))
		if err != nil {
			return nil, err
		}
		// Send exactly one credential, so the backend never has to choose
		// between two identities for the same request.
		if ident.Bearer != "" {
			httpReq.Header.Set("Authorization", "Bearer "+ident.Bearer)
		} else {
			httpReq.Header.Set("x-api-key", ident.APIKey)
		}
		if ua := cleanClientUA(ident.ClientUA); ua != "" {
			httpReq.Header.Set("X-MCP-Client", ua)
		}
		httpReq.Header.Set("content-type", "application/json")
		httpReq.Header.Set("accept", "application/json")

		res, err := c.http.Do(httpReq)
		if err != nil {
			// Transport-level failure (dial/timeout/etc): counts as a breaker failure.
			return nil, err
		}
		defer func() { _ = res.Body.Close() }()

		if err := responseError(res); err != nil {
			return nil, err
		}
		return nil, decode(res.Body)
	})
	if err != nil {
		return callError(err)
	}
	return nil
}

// maxClientUALen caps the forwarded User-Agent.
const maxClientUALen = 128

// cleanClientUA keeps only printable ASCII from a caller-supplied User-Agent,
// trims it and caps its length, so it is safe to send on as a header value.
func cleanClientUA(ua string) string {
	b := make([]byte, 0, len(ua))
	for i := 0; i < len(ua); i++ {
		if ua[i] >= 0x20 && ua[i] <= 0x7e {
			b = append(b, ua[i])
		}
	}
	out := strings.TrimSpace(string(b))
	if len(out) > maxClientUALen {
		out = strings.TrimSpace(out[:maxClientUALen])
	}
	return out
}

// maxErrorBodyBytes bounds how much of a 403 body is read to find its error code.
const maxErrorBodyBytes = 4 << 10

// responseError is statusError plus the one 403 the body tells apart: an
// account whose administrator turned MCP access off.
func responseError(res *http.Response) error {
	if res.StatusCode == http.StatusForbidden {
		var body struct {
			Error string `json:"error"`
		}
		if json.NewDecoder(io.LimitReader(res.Body, maxErrorBodyBytes)).Decode(&body) == nil &&
			body.Error == "mcp_disabled_for_account" {
			return ErrDisabledForAccount
		}
	}
	return statusError(res.StatusCode)
}

// statusError classifies a non-2xx status so the breaker counts only backend
// failures, and words it for the caller: what happened and what to change.
func statusError(code int) error {
	switch {
	case code == http.StatusUnauthorized:
		// Wrapped via errAuthFailure so IsSuccessful can exempt it from tripping the breaker.
		return &callerError{cause: errAuthFailure, msg: "ARMO rejected the credentials (401): the sign-in or access key is invalid or expired. Reconnect the ARMO connector, or check the access key, then retry"}
	case code == http.StatusForbidden:
		return &callerError{cause: errAuthFailure, msg: "ARMO denied this request (403): this user or access key may not read this data in this account. Do not retry as is: check the user's role in ARMO, or pass another account"}
	case code == http.StatusBadRequest:
		// Other 4xx are request-level errors, not backend health. Wrapped via
		// errClientRequest so IsSuccessful exempts them from the breaker.
		return &callerError{cause: errClientRequest, msg: "ARMO rejected this request (400): a filter or paging value is not accepted. Check the filter values, or retry with fewer filters"}
	case code == http.StatusNotFound:
		return &callerError{cause: errClientRequest, msg: "ARMO does not serve this data here (404). Retrying will not help"}
	case code == http.StatusPaymentRequired:
		// The backend answers 402 when the account's plan check fails (trial
		// ended, or the account is blocked or limited). The arguments are fine.
		return &callerError{cause: errClientRequest, msg: "ARMO does not serve this data for this account (402): the account's trial has ended, or the account is blocked or limited by its plan. The arguments are not the problem and retrying will not help: pass another account, or contact ARMO about the account"}
	case code == http.StatusTooManyRequests:
		return &callerError{cause: errClientRequest, msg: "ARMO is rate limiting this account (429): wait a few seconds, then retry with fewer calls"}
	case code >= 400 && code < 500:
		return &callerError{cause: errClientRequest, msg: fmt.Sprintf("ARMO rejected this request (%d). Check the arguments; retrying as is will not help", code)}
	case code < 200 || code >= 300:
		// 5xx (and any other non-2xx) responses indicate an unhealthy backend
		// and count as a breaker failure.
		return &callerError{cause: errBackendStatus, msg: fmt.Sprintf("ARMO backend error (status %d): a failure on ARMO's side. Retry once; if it repeats, ask for less (smaller page_size, more filters)", code)}
	}
	return nil
}

// callError words a failed call for the caller. Errors that already are worded
// pass through; what is left is the breaker and the transport.
func callError(err error) error {
	var worded *callerError
	switch {
	case errors.As(err, &worded), errors.Is(err, ErrDisabledForAccount):
		return err
	case errors.Is(err, gobreaker.ErrOpenState), errors.Is(err, gobreaker.ErrTooManyRequests):
		return &callerError{cause: fmt.Errorf("%w: %w", ErrBackendUnavailable, err), msg: "the ARMO backend is temporarily unavailable after repeated failures. Wait 30 seconds, then retry"}
	case errors.Is(err, context.DeadlineExceeded) || isTimeout(err):
		return &callerError{cause: err, msg: "ARMO did not answer in time (30 seconds). Ask for less (smaller page_size, more filters), then retry"}
	case errors.Is(err, context.Canceled):
		// Worded too: the raw transport error quotes the request URL.
		return &callerError{cause: err, msg: "the request was cancelled before ARMO answered"}
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return &callerError{cause: err, msg: "could not reach the ARMO backend. Retry shortly"}
	}
	return err
}

func isTimeout(err error) bool {
	var t interface{ Timeout() bool }
	return errors.As(err, &t) && t.Timeout()
}
