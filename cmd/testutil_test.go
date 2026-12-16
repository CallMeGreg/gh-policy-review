package cmd

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
)

// fakeClient is an in-memory Client used with synthetic data only.
type fakeClient struct {
	mu      sync.Mutex
	gql     func(query string, vars map[string]interface{}) (string, error)
	restFn  func(path string, out interface{}) (handled bool, err error)
	rest    map[string]string // path prefix -> JSON body
	restErr map[string]error  // path prefix -> error
	scopes  []string
	calls   []string
}

func (f *fakeClient) GraphQL(query string, vars map[string]interface{}, out interface{}) error {
	f.mu.Lock()
	f.calls = append(f.calls, "graphql")
	f.mu.Unlock()
	if f.gql == nil {
		return fmt.Errorf("unexpected GraphQL query")
	}
	body, err := f.gql(query, vars)
	if body != "" {
		if jsonErr := json.Unmarshal([]byte(body), out); jsonErr != nil {
			return jsonErr
		}
	}
	return err
}

func (f *fakeClient) REST(path string, out interface{}) error {
	f.mu.Lock()
	f.calls = append(f.calls, path)
	f.mu.Unlock()
	if f.restFn != nil {
		if handled, err := f.restFn(path, out); handled {
			return err
		}
	}
	keys := make([]string, 0, len(f.rest)+len(f.restErr))
	for k := range f.rest {
		keys = append(keys, k)
	}
	for k := range f.restErr {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	for _, k := range keys {
		if strings.HasPrefix(path, k) {
			if err, ok := f.restErr[k]; ok {
				return err
			}
			return json.Unmarshal([]byte(f.rest[k]), out)
		}
	}
	return fmt.Errorf("unexpected REST path %q", path)
}

func (f *fakeClient) TokenScopes() ([]string, bool) { return f.scopes, f.scopes != nil }

// -----------------------------------------------------------------------------
// Ruleset fixtures
// -----------------------------------------------------------------------------

type rsOpts struct {
	Name        string
	Target      string
	Enforcement string
	Source      string // Enterprise or Organization
	RefInclude  []string
	RefExclude  []string
	NameInclude []string
	NameExclude []string
	IDs         []string
	PropInclude []propertyTarget
	PropExclude []propertyTarget
	Bypass      []map[string]interface{}
}

func newRuleset(t *testing.T, o rsOpts) Ruleset {
	t.Helper()
	if o.Target == "" {
		o.Target = targetBranch
	}
	if o.Enforcement == "" {
		o.Enforcement = "ACTIVE"
	}
	if o.Source == "" {
		o.Source = sourceOrganization
	}
	conditions := map[string]interface{}{}
	if o.RefInclude != nil || o.RefExclude != nil {
		conditions["refName"] = map[string]interface{}{"include": o.RefInclude, "exclude": o.RefExclude}
	}
	if o.NameInclude != nil || o.NameExclude != nil {
		conditions["repositoryName"] = map[string]interface{}{"include": o.NameInclude, "exclude": o.NameExclude}
	}
	if o.IDs != nil {
		conditions["repositoryId"] = map[string]interface{}{"repositoryIds": o.IDs}
	}
	if o.PropInclude != nil || o.PropExclude != nil {
		conditions["repositoryProperty"] = map[string]interface{}{"include": o.PropInclude, "exclude": o.PropExclude}
	}
	source := map[string]interface{}{"__typename": o.Source, "login": "acme"}
	doc := map[string]interface{}{
		"databaseId": 1, "name": o.Name, "target": o.Target, "enforcement": o.Enforcement,
		"source": source, "conditions": conditions,
		"rules":        map[string]interface{}{"nodes": []map[string]string{{"type": "PULL_REQUEST"}}},
		"bypassActors": map[string]interface{}{"totalCount": len(o.Bypass), "nodes": o.Bypass},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var r Ruleset
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func repo(name, defaultBranch string, archived bool) repoRef {
	r := repoRef{ID: "R_" + name, Name: name, IsArchived: archived}
	if defaultBranch != "" {
		r.DefaultBranchRef = &branchRef{Name: defaultBranch}
	}
	return r
}

func repos(complete bool, list ...repoRef) result[repoListing] {
	return okResult(repoListing{Repos: list, Complete: complete})
}

func coverageFor(t *testing.T, rulesets []Ruleset, list result[repoListing], props result[propListing]) OrgRulesetCoverage {
	t.Helper()
	return computeCoverage(coverageInput{
		Org: "acme", TotalRepos: okResult(len(list.Value.Repos)), ArchivedRepos: okResult(0),
		Listed: true, Repos: list, Props: props, Rulesets: rulesets, RulesetsComplete: true,
	})
}

var allRepos = []string{"~ALL"}
