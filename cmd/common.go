package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cli/go-gh/v2/pkg/api"
	"github.com/pterm/pterm"
)

// -----------------------------------------------------------------------------
// API clients (cli/go-gh)
//
// Use these helpers for every GitHub API call. Prefer the GraphQL client: reach
// for REST only when the data you need is not exposed by the GraphQL API.
// -----------------------------------------------------------------------------

// NewGraphQLClient returns a go-gh GraphQL client for the given host. Pass
// "github.com" for GitHub.com, a "<subdomain>.ghe.com" host for GitHub
// Enterprise Cloud with data residency, or a GitHub Enterprise Server hostname.
func NewGraphQLClient(hostname string) (*api.GraphQLClient, error) {
	return api.NewGraphQLClient(api.ClientOptions{Host: hostname})
}

// NewRESTClient returns a go-gh REST client for the given host. Prefer
// NewGraphQLClient whenever the GraphQL API can return the same data.
func NewRESTClient(hostname string) (*api.RESTClient, error) {
	return api.NewRESTClient(api.ClientOptions{Host: hostname})
}

// Client is the read-only API surface used by the policy review. It exposes
// GraphQL queries and REST GET requests only, so the extension can never change
// anything in an enterprise.
type Client interface {
	// GraphQL runs a query and decodes the response's data object into out.
	GraphQL(query string, variables map[string]interface{}, out interface{}) error
	// REST issues a GET request for path and decodes the JSON body into out.
	REST(path string, out interface{}) error
	// TokenScopes returns the OAuth scopes granted to the token, when the API
	// reports them (fine-grained and app tokens do not).
	TokenScopes() ([]string, bool)
}

type ghClient struct {
	gql  *api.GraphQLClient
	rest *api.RESTClient
}

// NewClient builds a Client that talks to the given host through go-gh.
func NewClient(hostname string) (Client, error) {
	gql, err := NewGraphQLClient(hostname)
	if err != nil {
		return nil, fmt.Errorf("creating GraphQL client for %s: %w", hostname, err)
	}
	rest, err := NewRESTClient(hostname)
	if err != nil {
		return nil, fmt.Errorf("creating REST client for %s: %w", hostname, err)
	}
	return &ghClient{gql: gql, rest: rest}, nil
}

func (c *ghClient) GraphQL(query string, variables map[string]interface{}, out interface{}) error {
	return withRetry(func() error { return c.gql.Do(query, variables, out) })
}

func (c *ghClient) REST(path string, out interface{}) error {
	return withRetry(func() error { return c.rest.Get(path, out) })
}

func (c *ghClient) TokenScopes() ([]string, bool) {
	resp, err := c.rest.Request(http.MethodGet, "user", nil)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	header := resp.Header.Get("X-OAuth-Scopes")
	if header == "" && resp.Header.Get("X-OAuth-Client-Id") == "" {
		return nil, false
	}
	var scopes []string
	for _, scope := range strings.Split(header, ",") {
		if scope = strings.TrimSpace(scope); scope != "" {
			scopes = append(scopes, scope)
		}
	}
	return scopes, true
}

// -----------------------------------------------------------------------------
// Retries and error classification
// -----------------------------------------------------------------------------

var (
	sleepFn = time.Sleep
	nowFn   = time.Now
)

const (
	maxAttempts   = 4
	maxRateWait   = 70 * time.Minute
	defaultNapSec = 30
)

// withRetry retries transient failures: rate limits (primary, secondary and
// GraphQL) and 5xx gateway errors. Everything else is returned immediately.
func withRetry(call func() error) error {
	var err error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		err = call()
		if err == nil {
			return nil
		}
		wait, retry := retryDelay(err, attempt)
		if !retry || attempt == maxAttempts {
			return err
		}
		if wait > time.Minute {
			PrintWarning("GitHub rate limit reached; waiting %s before retrying", wait.Round(time.Second))
		}
		sleepFn(wait)
	}
	return err
}

func retryDelay(err error, attempt int) (time.Duration, bool) {
	var httpErr *api.HTTPError
	if errors.As(err, &httpErr) {
		switch httpErr.StatusCode {
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return time.Duration(1<<attempt) * time.Second, true
		case http.StatusTooManyRequests, http.StatusForbidden:
			if wait, ok := rateLimitWait(httpErr); ok {
				return wait, true
			}
		}
		return 0, false
	}
	var gqlErr *api.GraphQLError
	if errors.As(err, &gqlErr) {
		for _, item := range gqlErr.Errors {
			if item.Type == "RATE_LIMITED" {
				return time.Duration(defaultNapSec*attempt) * time.Second, true
			}
		}
	}
	return 0, false
}

// rateLimitWait works out how long to wait for a rate limited response, using
// Retry-After first and x-ratelimit-reset second.
func rateLimitWait(err *api.HTTPError) (time.Duration, bool) {
	if secs, convErr := strconv.Atoi(err.Headers.Get("Retry-After")); convErr == nil {
		return time.Duration(secs+1) * time.Second, true
	}
	if err.Headers.Get("X-Ratelimit-Remaining") == "0" {
		if reset, convErr := strconv.ParseInt(err.Headers.Get("X-Ratelimit-Reset"), 10, 64); convErr == nil {
			wait := time.Unix(reset, 0).Sub(nowFn()) + 2*time.Second
			if wait < time.Second {
				wait = time.Second
			}
			if wait <= maxRateWait {
				return wait, true
			}
		}
		return 0, false
	}
	if strings.Contains(strings.ToLower(err.Message), "secondary rate limit") {
		return 60 * time.Second, true
	}
	return 0, false
}

// httpStatus returns the HTTP status carried by err, or 0 when there is none.
func httpStatus(err error) int {
	var httpErr *api.HTTPError
	if errors.As(err, &httpErr) {
		return httpErr.StatusCode
	}
	return 0
}

// isScopeError reports whether a GraphQL error is about missing token scopes.
func isScopeError(err error) bool {
	var gqlErr *api.GraphQLError
	if errors.As(err, &gqlErr) {
		for _, item := range gqlErr.Errors {
			if item.Type == "INSUFFICIENT_SCOPES" {
				return true
			}
		}
	}
	return false
}

// describeError turns an API error into a short, user-facing reason.
func describeError(err error) string {
	if err == nil {
		return ""
	}
	var httpErr *api.HTTPError
	if errors.As(err, &httpErr) {
		message := strings.TrimSpace(strings.SplitN(httpErr.Message, "\n", 2)[0])
		switch httpErr.StatusCode {
		case http.StatusUnauthorized:
			return "authentication failed (HTTP 401); run gh auth login"
		case http.StatusForbidden:
			if strings.Contains(strings.ToLower(message), "saml") {
				return "blocked by SAML enforcement; authorize the token for SSO (HTTP 403)"
			}
			return "permission denied (HTTP 403): the token or user lacks the required scope or role. " + truncate(message, 160)
		case http.StatusNotFound:
			return "not available (HTTP 404): unsupported on this deployment or version, not configured, or insufficient access"
		}
		return fmt.Sprintf("HTTP %d: %s", httpErr.StatusCode, truncate(message, 160))
	}
	var gqlErr *api.GraphQLError
	if errors.As(err, &gqlErr) {
		if isScopeError(err) {
			return "token is missing required scopes (" + truncate(firstGraphQLMessage(gqlErr), 200) + ")"
		}
		return truncate(firstGraphQLMessage(gqlErr), 220)
	}
	return truncate(err.Error(), 220)
}

func firstGraphQLMessage(err *api.GraphQLError) string {
	if len(err.Errors) == 0 {
		return err.Error()
	}
	return err.Errors[0].Message
}

func truncate(text string, limit int) string {
	text = strings.Join(strings.Fields(text), " ")
	if len(text) <= limit {
		return text
	}
	return text[:limit-1] + "…"
}

// result holds a fetched value or the reason it could not be fetched, so one
// missing permission never aborts the whole review.
type result[T any] struct {
	Value T
	Err   error
}

func (r result[T]) ok() bool { return r.Err == nil }

func okResult[T any](value T) result[T] { return result[T]{Value: value} }

func failResult[T any](err error) result[T] { return result[T]{Err: err} }

// -----------------------------------------------------------------------------
// REST helpers
// -----------------------------------------------------------------------------

const restPageSize = 100

// restGet decodes a single REST response into T.
func restGet[T any](c Client, path string) result[T] {
	var value T
	if err := c.REST(path, &value); err != nil {
		return failResult[T](err)
	}
	return okResult(value)
}

// pageList is the outcome of a paginated REST listing.
type pageList[T any] struct {
	Items     []T
	Total     int  // total_count when the API reports it, else len(Items)
	Truncated bool // true when more items exist than were fetched
}

// restPages walks a paginated REST listing. When key is empty the response body
// is the array; otherwise the array lives under that key next to total_count.
// At most limit items are fetched (0 means no limit).
func restPages[T any](c Client, path, key string, limit int) result[pageList[T]] {
	var out pageList[T]
	separator := "?"
	if strings.Contains(path, "?") {
		separator = "&"
	}
	for page := 1; ; page++ {
		pagePath := fmt.Sprintf("%s%sper_page=%d&page=%d", path, separator, restPageSize, page)
		var items []T
		var reported int
		if key == "" {
			if err := c.REST(pagePath, &items); err != nil {
				return failResult[pageList[T]](err)
			}
		} else {
			var envelope map[string]json.RawMessage
			if err := c.REST(pagePath, &envelope); err != nil {
				return failResult[pageList[T]](err)
			}
			if raw, ok := envelope["total_count"]; ok {
				_ = json.Unmarshal(raw, &reported)
			}
			if raw, ok := envelope[key]; ok {
				if err := json.Unmarshal(raw, &items); err != nil {
					return failResult[pageList[T]](fmt.Errorf("decoding %q from %s: %w", key, path, err))
				}
			}
		}
		if reported > out.Total {
			out.Total = reported
		}
		out.Items = append(out.Items, items...)
		if limit > 0 && len(out.Items) >= limit {
			out.Truncated = len(out.Items) > limit || len(items) == restPageSize
			if len(out.Items) > limit {
				out.Items = out.Items[:limit]
			}
			break
		}
		if len(items) < restPageSize {
			break
		}
	}
	if out.Total < len(out.Items) {
		out.Total = len(out.Items)
	}
	return okResult(out)
}

// -----------------------------------------------------------------------------
// GraphQL fragments
//
// Enterprise Server schemas lag behind GitHub.com, and a token missing one
// scope fails the entire query. Settings are therefore requested as aliased
// fragments in a single query and re-run one by one when the batch fails, so a
// single unsupported field only marks that check as "could not evaluate".
// -----------------------------------------------------------------------------

// fragment is one aliased selection inside a batched GraphQL query.
type fragment struct {
	Alias     string
	Selection string
}

type fragmentResults map[string]result[json.RawMessage]

// fragmentQuery describes where fragments are spliced into a query.
type fragmentQuery struct {
	Template string   // fmt template with one %s for the fragments
	Path     []string // response path to the object holding the aliases
}

var (
	deniedMu     sync.Mutex
	deniedScopes = map[string]error{}
)

// runFragments executes the fragments as one query, falling back to one query
// per fragment when the batch fails. Fragments that failed because of missing
// token scopes are remembered so later calls skip them.
func runFragments(c Client, fq fragmentQuery, variables map[string]interface{}, frags []fragment) fragmentResults {
	results := fragmentResults{}
	var pending []fragment
	deniedMu.Lock()
	for _, f := range frags {
		if err, denied := deniedScopes[fq.Template+"|"+f.Alias]; denied {
			results[f.Alias] = failResult[json.RawMessage](err)
		} else {
			pending = append(pending, f)
		}
	}
	deniedMu.Unlock()
	if len(pending) == 0 {
		return results
	}

	values, err := queryFragments(c, fq, variables, pending)
	if err == nil {
		for _, f := range pending {
			results[f.Alias] = okResult(values[f.Alias])
		}
		return results
	}
	if len(pending) == 1 {
		results[pending[0].Alias] = failResult[json.RawMessage](err)
		recordDenied(fq, pending[0].Alias, err)
		return results
	}

	for _, f := range pending {
		values, err := queryFragments(c, fq, variables, []fragment{f})
		if err != nil {
			results[f.Alias] = failResult[json.RawMessage](err)
			recordDenied(fq, f.Alias, err)
			continue
		}
		results[f.Alias] = okResult(values[f.Alias])
	}
	return results
}

func recordDenied(fq fragmentQuery, alias string, err error) {
	if isScopeError(err) {
		deniedMu.Lock()
		deniedScopes[fq.Template+"|"+alias] = err
		deniedMu.Unlock()
	}
}

func queryFragments(c Client, fq fragmentQuery, variables map[string]interface{}, frags []fragment) (map[string]json.RawMessage, error) {
	selections := make([]string, 0, len(frags))
	for _, f := range frags {
		selections = append(selections, fmt.Sprintf("%s: %s", f.Alias, f.Selection))
	}
	query := fmt.Sprintf(fq.Template, strings.Join(selections, "\n"))

	var raw json.RawMessage
	if err := c.GraphQL(query, variables, &raw); err != nil {
		return nil, err
	}
	node := raw
	for _, step := range fq.Path {
		var children map[string]json.RawMessage
		if err := json.Unmarshal(node, &children); err != nil {
			return nil, fmt.Errorf("decoding GraphQL response at %q: %w", step, err)
		}
		child, ok := children[step]
		if !ok || string(child) == "null" {
			return nil, fmt.Errorf("GraphQL response has no %q (not found, or the token cannot see it)", step)
		}
		node = child
	}
	var values map[string]json.RawMessage
	if err := json.Unmarshal(node, &values); err != nil {
		return nil, fmt.Errorf("decoding GraphQL fragments: %w", err)
	}
	return values, nil
}

// decodeFragment decodes the fragment named alias into T.
func decodeFragment[T any](results fragmentResults, alias string) result[T] {
	r, ok := results[alias]
	if !ok {
		return failResult[T](fmt.Errorf("fragment %q was not requested", alias))
	}
	if r.Err != nil {
		return failResult[T](r.Err)
	}
	var value T
	if len(r.Value) == 0 || string(r.Value) == "null" {
		return okResult(value)
	}
	if err := json.Unmarshal(r.Value, &value); err != nil {
		return failResult[T](fmt.Errorf("decoding %q: %w", alias, err))
	}
	return okResult(value)
}

// -----------------------------------------------------------------------------
// Hostname handling
// -----------------------------------------------------------------------------

// NormalizeHostname accepts a bare hostname or a URL and returns the host that
// go-gh expects, defaulting to github.com.
func NormalizeHostname(input string) (string, error) {
	host := strings.TrimSpace(input)
	if host == "" {
		return "github.com", nil
	}
	if strings.Contains(host, "://") {
		parsed, err := url.Parse(host)
		if err != nil || parsed.Host == "" {
			return "", fmt.Errorf("invalid --hostname %q: expected a host such as github.com or github.example.com", input)
		}
		host = parsed.Host
	}
	host = strings.TrimSuffix(strings.SplitN(host, "/", 2)[0], ":443")
	host = strings.ToLower(host)
	if host == "" || strings.ContainsAny(host, " \t") {
		return "", fmt.Errorf("invalid --hostname %q: expected a host such as github.com or github.example.com", input)
	}
	return host, nil
}

// -----------------------------------------------------------------------------
// Enterprise organizations (GraphQL)
// -----------------------------------------------------------------------------

// Organization is a minimal view of a GitHub organization.
type Organization struct {
	Login      string `json:"login"`
	Name       string `json:"name,omitempty"`
	DatabaseID int    `json:"databaseId,omitempty"`
}

// ListEnterpriseOrganizations returns every organization that belongs to an
// enterprise. Listing the organizations in an enterprise is only supported by
// the GraphQL API, so REST is not an option here.
func ListEnterpriseOrganizations(c Client, enterprise string) ([]Organization, error) {
	if enterprise == "" {
		return nil, fmt.Errorf("--enterprise is required")
	}

	const query = `query($slug: String!, $first: Int!, $endCursor: String) {
		enterprise(slug: $slug) {
			organizations(first: $first, after: $endCursor, orderBy: {field: LOGIN, direction: ASC}) {
				nodes {
					login
					name
					databaseId
				}
				pageInfo {
					hasNextPage
					endCursor
				}
			}
		}
	}`

	var (
		orgs      []Organization
		endCursor *string
	)
	for {
		variables := map[string]interface{}{
			"slug":      enterprise,
			"first":     100,
			"endCursor": endCursor,
		}
		var response struct {
			Enterprise *struct {
				Organizations struct {
					Nodes    []Organization
					PageInfo struct {
						HasNextPage bool
						EndCursor   string
					}
				}
			}
		}
		if err := c.GraphQL(query, variables, &response); err != nil {
			return nil, fmt.Errorf("listing organizations in enterprise %q: %w", enterprise, err)
		}
		if response.Enterprise == nil {
			return nil, fmt.Errorf("enterprise %q was not found or is not visible to this token", enterprise)
		}
		orgs = append(orgs, response.Enterprise.Organizations.Nodes...)
		if !response.Enterprise.Organizations.PageInfo.HasNextPage {
			return orgs, nil
		}
		cursor := response.Enterprise.Organizations.PageInfo.EndCursor
		endCursor = &cursor
	}
}

// -----------------------------------------------------------------------------
// pterm helpers (pterm/pterm)
// -----------------------------------------------------------------------------

// PrintInfo prints a formatted informational message.
func PrintInfo(format string, args ...interface{}) {
	pterm.Info.Println(fmt.Sprintf(format, args...))
}

// PrintSuccess prints a formatted success message.
func PrintSuccess(format string, args ...interface{}) {
	pterm.Success.Println(fmt.Sprintf(format, args...))
}

// PrintWarning prints a formatted warning message.
func PrintWarning(format string, args ...interface{}) {
	pterm.Warning.Println(fmt.Sprintf(format, args...))
}

// StartSpinner starts and returns a pterm spinner with the given text.
func StartSpinner(text string) (*pterm.SpinnerPrinter, error) {
	return pterm.DefaultSpinner.Start(text)
}

// RenderTable renders a table with a bold header row.
func RenderTable(header []string, rows [][]string) error {
	data := append([][]string{header}, rows...)
	return pterm.DefaultTable.WithHasHeader(true).WithData(data).Render()
}
