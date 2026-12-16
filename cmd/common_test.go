package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cli/go-gh/v2/pkg/api"
)

func TestNormalizeHostname(t *testing.T) {
	tests := []struct {
		in, want string
		wantErr  bool
	}{
		{"", "github.com", false},
		{"GitHub.com", "github.com", false},
		{"https://octo.ghe.com/", "octo.ghe.com", false},
		{"github.example.com:443", "github.example.com", false},
		{"https://ghes.example.com/api/v3", "ghes.example.com", false},
		{"not a host", "", true},
	}
	for _, tc := range tests {
		got, err := NormalizeHostname(tc.in)
		if (err != nil) != tc.wantErr || got != tc.want {
			t.Errorf("NormalizeHostname(%q) = %q, %v; want %q, error=%v", tc.in, got, err, tc.want, tc.wantErr)
		}
	}
}

func TestRestPagesPaginatesAndReportsTruncation(t *testing.T) {
	page := func(path string, out interface{}) (bool, error) {
		var body string
		switch {
		case strings.HasSuffix(path, "&page=1"), strings.HasSuffix(path, "&page=2"):
			body = items(100)
		default:
			body = items(30)
		}
		return true, json.Unmarshal([]byte(body), out)
	}
	c := &fakeClient{restFn: page}

	all := restPages[loginNode](c, "orgs/acme/members", "", 0)
	if !all.ok() || len(all.Value.Items) != 230 || all.Value.Total != 230 || all.Value.Truncated {
		t.Fatalf("unexpected result: %+v err=%v", all.Value.Total, all.Err)
	}

	limited := restPages[loginNode](c, "orgs/acme/members", "", 150)
	if !limited.ok() || len(limited.Value.Items) != 150 || !limited.Value.Truncated {
		t.Fatalf("limit should truncate: items=%d truncated=%v", len(limited.Value.Items), limited.Value.Truncated)
	}
}

func items(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprintf(`{"login":"user%d"}`, i)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func TestRunFragmentsFallsBackAndRemembersDeniedScopes(t *testing.T) {
	deniedMu.Lock()
	deniedScopes = map[string]error{}
	deniedMu.Unlock()

	scopeErr := &api.GraphQLError{Errors: []api.GraphQLErrorItem{{Type: "INSUFFICIENT_SCOPES", Message: "needs admin:org"}}}
	queries := 0
	c := &fakeClient{gql: func(query string, vars map[string]interface{}) (string, error) {
		queries++
		if strings.Contains(query, "secret: ") {
			return "", scopeErr
		}
		return `{"organization":{"good":1,"other":2}}`, nil
	}}
	frags := []fragment{{"good", "a"}, {"secret", "b"}, {"other", "c"}}

	first := runFragments(c, orgFragments, map[string]interface{}{"login": "x"}, frags)
	if first["good"].Err != nil || first["other"].Err != nil {
		t.Fatalf("fragments without the denied field must still succeed: %+v", first)
	}
	if first["secret"].Err == nil || !isScopeError(first["secret"].Err) {
		t.Fatalf("the denied fragment must carry its scope error, got %v", first["secret"].Err)
	}
	callsAfterFirst := queries

	second := runFragments(c, orgFragments, map[string]interface{}{"login": "x"}, frags)
	if second["secret"].Err == nil {
		t.Fatal("the denied fragment must stay denied")
	}
	if extra := queries - callsAfterFirst; extra != 1 {
		t.Errorf("second run used %d queries, want 1 (the denied fragment is skipped)", extra)
	}
}

func TestErrorClassification(t *testing.T) {
	notFound := &api.HTTPError{StatusCode: http.StatusNotFound}
	forbidden := &api.HTTPError{StatusCode: http.StatusForbidden, Message: "Resource not accessible"}
	if httpStatus(notFound) != 404 || httpStatus(errors.New("x")) != 0 {
		t.Error("httpStatus misclassified")
	}
	if !strings.Contains(describeError(notFound), "HTTP 404") || !strings.Contains(describeError(forbidden), "permission denied") {
		t.Errorf("unexpected descriptions: %q / %q", describeError(notFound), describeError(forbidden))
	}
}

func TestWithRetry(t *testing.T) {
	var slept []time.Duration
	sleepFn = func(d time.Duration) { slept = append(slept, d) }
	defer func() { sleepFn = time.Sleep }()

	calls := 0
	err := withRetry(func() error {
		calls++
		if calls < 3 {
			return &api.HTTPError{StatusCode: http.StatusBadGateway}
		}
		return nil
	})
	if err != nil || calls != 3 || len(slept) != 2 {
		t.Errorf("transient errors should be retried: err=%v calls=%d sleeps=%d", err, calls, len(slept))
	}

	calls = 0
	err = withRetry(func() error {
		calls++
		return &api.HTTPError{StatusCode: http.StatusForbidden, Message: "Resource not accessible"}
	})
	if err == nil || calls != 1 {
		t.Errorf("permission errors must not be retried: err=%v calls=%d", err, calls)
	}
}
