package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/cli/go-gh/v2/pkg/api"
)

func mustJSON(t *testing.T, v interface{}) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func ownersResponse(logins ...string) string {
	nodes := make([]string, len(logins))
	for i, l := range logins {
		nodes[i] = fmt.Sprintf(`{"login":%q}`, l)
	}
	return fmt.Sprintf(`{"enterprise":{"ownerInfo":{"owners":{"nodes":[%s]},"oidc":null}}}`, strings.Join(nodes, ","))
}

func TestDetectDeployment(t *testing.T) {
	tests := []struct {
		name         string
		host         string
		override     string
		gql          func(string, map[string]interface{}) (string, error)
		rest         map[string]string
		wantKind     string
		wantEMU      bool
		wantEMUKnown bool
		wantVersion  string
	}{
		{name: "data residency tenant", host: "octo.ghe.com", wantKind: kindGHECDR, wantEMU: true, wantEMUKnown: true},
		{
			name: "github.com with standard owner logins", host: "github.com",
			gql:      func(string, map[string]interface{}) (string, error) { return ownersResponse("alice", "bob"), nil },
			wantKind: kindGHEC, wantEMU: false, wantEMUKnown: true,
		},
		{
			name: "github.com with managed owner logins", host: "github.com",
			gql:      func(string, map[string]interface{}) (string, error) { return ownersResponse("alice_acme"), nil },
			wantKind: kindGHECEMU, wantEMU: true, wantEMUKnown: true,
		},
		{
			name: "github.com with an OIDC identity provider", host: "github.com",
			gql: func(string, map[string]interface{}) (string, error) {
				return `{"enterprise":{"ownerInfo":{"owners":{"nodes":[{"login":"alice"}]},"oidc":{"providerType":"AZURE_AD"}}}}`, nil
			},
			wantKind: kindGHECEMU, wantEMU: true, wantEMUKnown: true,
		},
		{
			name: "github.com when the owners cannot be read", host: "github.com",
			gql:      func(string, map[string]interface{}) (string, error) { return "", errForbidden },
			wantKind: kindGHEC, wantEMUKnown: false,
		},
		{
			name: "enterprise server", host: "ghes.example.com",
			rest:     map[string]string{"meta": `{"installed_version":"3.14.2"}`},
			wantKind: kindGHES, wantEMUKnown: true, wantVersion: "3.14.2",
		},
		{
			name: "override on github.com", host: "github.com", override: kindGHECEMU,
			wantKind: kindGHECEMU, wantEMU: true, wantEMUKnown: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			deniedMu.Lock()
			deniedScopes = map[string]error{}
			deniedMu.Unlock()
			c := &fakeClient{gql: tc.gql, rest: tc.rest}
			d := detectDeployment(c, tc.host, "acme", tc.override)
			if d.Kind != tc.wantKind || d.EMU != tc.wantEMU || d.EMUKnown != tc.wantEMUKnown || d.Version != tc.wantVersion {
				t.Errorf("got %+v, want kind=%s emu=%v known=%v version=%q", d, tc.wantKind, tc.wantEMU, tc.wantEMUKnown, tc.wantVersion)
			}
			if d.Label == "" || d.Host != tc.host {
				t.Errorf("label and host must be set: %+v", d)
			}
		})
	}
}

func TestParseDeploymentOverride(t *testing.T) {
	for _, in := range []string{"", "auto", " AUTO "} {
		if got, err := parseDeploymentOverride(in); err != nil || got != "" {
			t.Errorf("parseDeploymentOverride(%q) = %q, %v; want no override", in, got, err)
		}
	}
	for _, in := range []string{"ghec", "GHEC-EMU", "ghec-dr", "ghes"} {
		if got, err := parseDeploymentOverride(in); err != nil || got != strings.ToLower(in) {
			t.Errorf("parseDeploymentOverride(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := parseDeploymentOverride("gitlab"); err == nil || !strings.Contains(err.Error(), "invalid --deployment") {
		t.Errorf("unknown deployments must be rejected with context, got %v", err)
	}
}

func TestMissingScopes(t *testing.T) {
	all := []string{"admin:enterprise", "admin:org", "read:audit_log", "scim:enterprise"}
	if got := missingScopes(all, managedDeployment()); len(got) != 0 {
		t.Errorf("nothing is missing, got %v", got)
	}
	if got := missingScopes([]string{"repo"}, cloudDeployment()); strings.Join(got, ",") != "admin:enterprise,admin:org,read:audit_log" {
		t.Errorf("scim:enterprise is only needed for managed users, got %v", got)
	}
	if got := missingScopes(nil, managedDeployment()); len(got) != 4 {
		t.Errorf("managed users need the SCIM scope too, got %v", got)
	}
}

func TestRunReviewRejectsBadInputBeforeAnyRequest(t *testing.T) {
	tests := []struct {
		name string
		opts reviewOptions
		want string
	}{
		{"missing enterprise", reviewOptions{Concurrency: 1}, "--enterprise is required"},
		{"bad hostname", reviewOptions{Enterprise: "acme", Hostname: "not a host", Concurrency: 1}, "invalid --hostname"},
		{"bad concurrency", reviewOptions{Enterprise: "acme", Concurrency: 0}, "--concurrency must be at least 1"},
		{"bad fail-on", reviewOptions{Enterprise: "acme", Concurrency: 1, FailOn: "severe"}, "invalid --fail-on"},
		{"bad deployment", reviewOptions{Enterprise: "acme", Concurrency: 1, Deployment: "gitlab"}, "invalid --deployment"},
		{"bad format", reviewOptions{Enterprise: "acme", Concurrency: 1, Format: "docx", FormatExplicit: true}, "invalid --format \"docx\": use pdf, markdown or json"},
		{"format contradicts output", reviewOptions{Enterprise: "acme", Concurrency: 1, Format: "pdf", FormatExplicit: true, Output: "review.md"}, "--format pdf does not match the --output file \"review.md\""},
		{"JSON overwrites PDF", reviewOptions{Enterprise: "acme", Concurrency: 1, Format: "pdf", FormatExplicit: true, Output: "review.pdf", JSONOutput: "review.pdf"}, "--json and --output must use different paths"},
		{"JSON overwrites inferred Markdown", reviewOptions{Enterprise: "acme", Concurrency: 1, Output: "review.md", JSONOutput: "./review.md"}, "would overwrite the Markdown report"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := runReview(tc.opts)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

func TestResolveFormatAndDefaultPaths(t *testing.T) {
	tests := []struct {
		value    string
		explicit bool
		output   string
		want     string
		wantErr  bool
	}{
		{"pdf", false, "", formatPDF, false},
		{"", false, "", formatPDF, false},
		{"pdf", false, "out/review.md", formatMarkdown, false},
		{"pdf", false, "review.MARKDOWN", formatMarkdown, false},
		{"pdf", false, "review.json", formatJSON, false},
		{"pdf", false, "review.txt", formatPDF, false},
		{"markdown", true, "", formatMarkdown, false},
		{"MD", true, "review.txt", formatMarkdown, false},
		{"json", true, "review.JSON", formatJSON, false},
		{"json", true, "review.pdf", "", true},
		{"docx", true, "", "", true},
	}
	for _, tc := range tests {
		got, err := resolveFormat(tc.value, tc.explicit, tc.output)
		if (err != nil) != tc.wantErr || got != tc.want {
			t.Errorf("resolveFormat(%q, %v, %q) = %q, %v; want %q (error %v)", tc.value, tc.explicit, tc.output, got, err, tc.want, tc.wantErr)
		}
	}

	for format, want := range map[string]string{
		formatPDF:      "policy-review-acme-2026-03-01.pdf",
		formatMarkdown: "policy-review-acme-2026-03-01.md",
		formatJSON:     "policy-review-acme-2026-03-01.json",
	} {
		if got := defaultOutputPath("acme", testNow, format); got != want {
			t.Errorf("defaultOutputPath(%s) = %q, want %q", format, got, want)
		}
	}

	r := evaluate(cloudDeployment(), baseEnterprise())
	for format, prefix := range map[string]string{formatPDF: "%PDF-", formatMarkdown: "# GitHub policy review: acme", formatJSON: "{"} {
		data, err := renderReport(r, format)
		if err != nil || !strings.HasPrefix(string(data), prefix) {
			t.Errorf("renderReport(%s) starts with %q, error %v", format, truncate(string(data), 20), err)
		}
	}
}

func TestJSONSidecarPaths(t *testing.T) {
	if write, err := jsonSidecar(formatJSON, "report.json", "./report.json"); err != nil || write {
		t.Fatalf("identical JSON destinations should be written once, got %v, %v", write, err)
	}
	if write, err := jsonSidecar(formatPDF, "report.pdf", "report.json"); err != nil || !write {
		t.Fatalf("a separate JSON copy should be written, got %v, %v", write, err)
	}

	dir := t.TempDir()
	report := filepath.Join(dir, "report.pdf")
	alias := filepath.Join(dir, "copy.json")
	if err := os.WriteFile(report, []byte("previous report"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(report, alias); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	if write, err := jsonSidecar(formatPDF, report, alias); err == nil || write {
		t.Errorf("different names for the same file should conflict, got %v, %v", write, err)
	}
}

func TestSelectOrganizations(t *testing.T) {
	all := []Organization{{Login: "Alpha"}, {Login: "beta"}, {Login: "gamma"}}
	if got := selectOrganizations(all, collectOptions{OrgFilter: []string{" alpha ", "GAMMA", "missing"}}); len(got) != 2 || got[0].Login != "Alpha" || got[1].Login != "gamma" {
		t.Errorf("filter is case-insensitive and ignores unknown names, got %+v", got)
	}
	if got := selectOrganizations(all, collectOptions{MaxOrgs: 2}); len(got) != 2 {
		t.Errorf("max-orgs should cap the list, got %+v", got)
	}
	if got := selectOrganizations(all, collectOptions{}); len(got) != 3 {
		t.Errorf("no options select everything, got %+v", got)
	}
}

func TestListEnterpriseOrganizationsPaginates(t *testing.T) {
	var cursors []interface{}
	c := &fakeClient{gql: func(query string, vars map[string]interface{}) (string, error) {
		if !strings.Contains(query, "enterprise(slug: $slug)") {
			t.Errorf("organizations must be listed through the enterprise GraphQL field: %s", query)
		}
		cursors = append(cursors, vars["endCursor"])
		if vars["endCursor"] == nil || vars["endCursor"] == (*string)(nil) {
			return `{"enterprise":{"organizations":{"nodes":[{"login":"a"}],"pageInfo":{"hasNextPage":true,"endCursor":"c1"}}}}`, nil
		}
		return `{"enterprise":{"organizations":{"nodes":[{"login":"b"}],"pageInfo":{"hasNextPage":false}}}}`, nil
	}}
	orgs, err := ListEnterpriseOrganizations(c, "acme")
	if err != nil || len(orgs) != 2 || orgs[0].Login != "a" || orgs[1].Login != "b" {
		t.Fatalf("got %+v, %v", orgs, err)
	}

	missing := &fakeClient{gql: func(string, map[string]interface{}) (string, error) { return `{"enterprise":null}`, nil }}
	if _, err := ListEnterpriseOrganizations(missing, "acme"); err == nil || !strings.Contains(err.Error(), `"acme"`) {
		t.Errorf("an unknown enterprise must produce a contextual error, got %v", err)
	}
	if _, err := ListEnterpriseOrganizations(c, ""); err == nil {
		t.Error("an empty slug must be rejected")
	}
}

// fakeEnterprise is a synthetic enterprise served through the same client
// interface the real collectors use.
type fakeEnterprise struct {
	t       *testing.T
	mu      sync.Mutex
	queries []string
}

func (f *fakeEnterprise) gql(query string, vars map[string]interface{}) (string, error) {
	f.mu.Lock()
	f.queries = append(f.queries, query)
	f.mu.Unlock()

	spec := specByID(f.t, "base-permission")
	switch {
	case strings.Contains(query, "viewerIsAdmin"):
		return `{"enterprise":{"name":"Acme Corp","url":"https://github.com/enterprises/acme","viewerIsAdmin":true,"organizations":{"totalCount":2}}}`, nil
	case strings.Contains(query, "organizationLogins"):
		return `{"enterprise":{"ownerInfo":{"outside":{"totalCount":30}}}}`, nil
	case strings.Contains(query, "ownerInfo"):
		return fmt.Sprintf(`{"enterprise":{"ownerInfo":{
			"owners":{"totalCount":2,"nodes":[{"login":"root1"},{"login":"root2"}]},
			"ipEnabled":"DISABLED",
			%q:"NO_POLICY",
			%q:{"totalCount":2,"nodes":[{"login":"alpha"},{"login":"beta"}]},
			%q:{"totalCount":5,"nodes":[]}
		}}}`, policyAlias(spec), policyOrgAlias(spec, 0), policyOrgAlias(spec, 2)), nil
	case strings.Contains(query, "securityContactEmail"):
		return `{"enterprise":{"securityContact":"","members":{"totalCount":40},"rulesets":{"totalCount":0,"nodes":[]}}}`, nil
	case strings.Contains(query, "repositories(first: $first"):
		return `{"organization":{"repositories":{"nodes":[
			{"id":"R_1","name":"one","defaultBranchRef":{"name":"main"}},
			{"id":"R_2","name":"two","defaultBranchRef":{"name":"trunk"}}
		],"pageInfo":{"hasNextPage":false}}}}`, nil
	case strings.Contains(query, "organization(login: $login)"):
		login, _ := vars["login"].(string)
		ruleset := mustJSON(f.t, newRuleset(f.t, rsOpts{Name: "main branches", NameInclude: allRepos, RefInclude: []string{"refs/heads/main"}}))
		return fmt.Sprintf(`{"organization":{
			"repos":{"totalCount":2},"archived":{"totalCount":0},"members":{"totalCount":20},"teams":{"totalCount":3},
			"ipEnabled":"DISABLED",
			"rulesets":{"totalCount":1,"nodes":[%s]}
		}}`, strings.Replace(ruleset, `"login":"acme"`, fmt.Sprintf(`"login":%q`, login), 1)), nil
	}
	return "", fmt.Errorf("unexpected GraphQL query: %s", query)
}

func (f *fakeEnterprise) rest(path string, out interface{}) (bool, error) {
	body := func(s string) (bool, error) { return true, json.Unmarshal([]byte(s), out) }
	switch {
	case path == "enterprises/acme/actions/permissions":
		return body(`{"enabled_organizations":"all","allowed_actions":"all","sha_pinning_required":false}`)
	case path == "enterprises/acme/actions/permissions/workflow":
		return body(`{"default_workflow_permissions":"write","can_approve_pull_request_reviews":false}`)
	case strings.HasPrefix(path, "enterprises/acme/audit-log/streams"):
		return body(`[]`)
	case strings.HasPrefix(path, "enterprises/acme/license-compliance/policies/default"):
		return body(`{"licenses":{"allowed":[{"spdx_id":"MIT"}]},"packages":[]}`)
	case strings.HasPrefix(path, "enterprises/acme/actions/oidc/customization/properties/repo"):
		return body(`[{"custom_property_name":"environment","inclusion_source":"enterprise"}]`)
	case strings.HasPrefix(path, "enterprises/acme/"):
		return true, &api.HTTPError{StatusCode: 404, Message: "Not Found"}
	case strings.HasPrefix(path, "orgs/alpha/members"):
		nodes := make([]string, 12)
		for i := range nodes {
			nodes[i] = fmt.Sprintf(`{"login":"owner%d"}`, i)
		}
		return body("[" + strings.Join(nodes, ",") + "]")
	case strings.HasPrefix(path, "orgs/alpha/installations"):
		return body(`{"total_count":1,"installations":[{"id":1,"app_slug":"deploy-bot","repository_selection":"all","permissions":{"organization_administration":"write"}}]}`)
	case strings.HasPrefix(path, "orgs/alpha/hooks"):
		return body(`[]`)
	case strings.HasPrefix(path, "orgs/alpha/actions/permissions/workflow"):
		return body(`{"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}`)
	case strings.HasPrefix(path, "orgs/alpha/"):
		return true, &api.HTTPError{StatusCode: 403, Message: "Resource not accessible by personal access token"}
	}
	return false, nil
}

func TestCollectAndEvaluateAgainstAFakeEnterprise(t *testing.T) {
	deniedMu.Lock()
	deniedScopes = map[string]error{}
	deniedMu.Unlock()

	fake := &fakeEnterprise{t: t}
	c := &fakeClient{gql: fake.gql, restFn: fake.rest}
	d := cloudDeployment()
	opts := collectOptions{Enterprise: "acme", Hostname: "github.com", Concurrency: 2, Deployment: d}

	ent, err := collectEnterprise(c, opts)
	if err != nil {
		t.Fatal(err)
	}
	if ent.Name != "Acme Corp" || !ent.ViewerIsAdmin || ent.OrgCount != 2 {
		t.Fatalf("enterprise header = %+v", ent)
	}

	orgs := collectOrganizations(c, opts, ent, []Organization{{Login: "alpha"}}, nil)
	if len(orgs) != 1 || orgs[0] == nil || !orgs[0].RepoListed {
		t.Fatalf("organization data = %+v", orgs)
	}

	r := Evaluate(d, opts, ent, orgs, testNow, "test")

	// Enterprise level facts.
	if f := findFinding(r, "MON-AUDIT-STREAM-NONE"); f == nil || f.Severity != severityHigh {
		t.Errorf("audit stream finding = %+v", f)
	}
	if f := findFinding(r, "MON-SECURITY-CONTACT"); f == nil {
		t.Error("an empty security contact must be flagged")
	}
	if inv := findInventory(r, "OIDC custom repository property inclusions (enterprise level)"); inv == nil || inv.Count != 1 {
		t.Errorf("OIDC inclusions = %+v", inv)
	}
	if opt := findOptional(r, "License compliance policy"); opt == nil || opt.Status != "Enabled" {
		t.Errorf("license policy = %+v", opt)
	}
	// The policy is not enforced by the enterprise, so organizations are listed.
	if f := findFinding(r, "POL-BASE-PERMISSION"); f == nil || f.Severity != severityHigh || strings.Join(f.Orgs, ",") != "alpha,beta" {
		t.Errorf("base permission fallback = %+v", f)
	}
	// Only one of the two enterprise organizations was reviewed, so the permissive
	// enterprise value is reported with a caveat instead of being replaced by org findings.
	if f := findFinding(r, "CICD-ACTIONS-ALLOW-ALL"); f == nil || !strings.Contains(f.Scope, "Enterprise policy") {
		t.Errorf("actions finding = %+v", f)
	}

	// Organization level facts.
	if f := findFinding(r, "IAM-ORG-OWNERS"); f == nil || f.Severity != severityHigh {
		t.Errorf("owners finding = %+v", f)
	}
	if f := findFinding(r, "IAM-APP-EXCESSIVE-PERMISSIONS"); f == nil || f.Severity != severityCritical || !strings.Contains(f.Detail, "deploy-bot") {
		t.Errorf("app finding = %+v", f)
	}
	if f := findFinding(r, "IAM-OUTSIDE-COLLABORATORS"); f == nil || f.Severity != severityMedium {
		t.Errorf("outside collaborator finding = %+v", f)
	}
	// A literal ref name only counts where the repository's default branch has that
	// name, so the repositories were listed: "one" (main) is covered, "two" (trunk) is not.
	if cov := r.Rulesets.Coverage; len(cov) != 1 || cov[0].DefaultBranchProven != 1 || cov[0].DefaultBranchUncovered != 1 || cov[0].DefaultBranchUnknown != 0 {
		t.Errorf("ruleset coverage = %+v", cov)
	}
	if findFinding(r, "POL-RULESET-NO-COVERAGE") != nil {
		t.Error("one repository is covered, so this is not a coverage gap")
	}

	// Anything the token could not read is reported, never silently dropped.
	if findGap(r, "Organization webhooks") != nil {
		t.Error("an empty webhook list is not a gap")
	}
	if g := findGap(r, "Fine-grained personal access tokens"); g == nil || g.Orgs[0] != "alpha" || !strings.Contains(g.Reason, "permission denied") {
		t.Errorf("PAT gap = %+v", g)
	}

	// The collectors only read: the Client interface has no write verb, and every
	// GraphQL document must be a query.
	for _, q := range fake.queries {
		if strings.Contains(strings.ToLower(q), "mutation") {
			t.Errorf("collectors must never send mutations: %s", q)
		}
	}
}
