package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cli/go-gh/v2/pkg/api"
	"github.com/pterm/pterm"
)

var testNow = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

var errForbidden = &api.HTTPError{StatusCode: http.StatusForbidden, Message: "Resource not accessible by personal access token"}

// markNotApplicable turns every result field of a collected-data struct into a
// "not applicable" failure so a test only has to fill in what it checks.
func markNotApplicable(v interface{}) {
	rv := reflect.ValueOf(v).Elem()
	for i := 0; i < rv.NumField(); i++ {
		f := rv.Field(i)
		if f.Kind() == reflect.Struct && f.NumField() == 2 && f.Type().Field(1).Name == "Err" {
			f.Field(1).Set(reflect.ValueOf(errNotApplicable))
		}
	}
}

func baseEnterprise() *enterpriseData {
	e := &enterpriseData{Slug: "acme", Name: "Acme", ViewerIsAdmin: true}
	markNotApplicable(e)
	return e
}

func baseOrg(login string) *orgData {
	o := &orgData{Org: Organization{Login: login}}
	markNotApplicable(o)
	return o
}

func cloudDeployment() Deployment {
	return Deployment{Kind: kindGHEC, Label: deploymentLabel(kindGHEC), Host: "github.com", EMUKnown: true}
}

func managedDeployment() Deployment {
	return Deployment{Kind: kindGHECDR, Label: deploymentLabel(kindGHECDR), Host: "octo.ghe.com", EMU: true, EMUKnown: true}
}

func serverDeployment() Deployment {
	return Deployment{Kind: kindGHES, Label: deploymentLabel(kindGHES), Host: "ghes.example.com", Version: "3.14.0", EMUKnown: true}
}

func evaluateWith(opts collectOptions, d Deployment, e *enterpriseData, orgs ...*orgData) *Report {
	opts.Enterprise, opts.Hostname = "acme", d.Host
	if e.OrgCount < len(orgs) {
		e.OrgCount = len(orgs)
	}
	return Evaluate(d, opts, e, orgs, testNow, "test")
}

func evaluate(d Deployment, e *enterpriseData, orgs ...*orgData) *Report {
	return evaluateWith(collectOptions{}, d, e, orgs...)
}

func findFinding(r *Report, id string) *Finding {
	for i := range r.Findings {
		if r.Findings[i].ID == id {
			return &r.Findings[i]
		}
	}
	return nil
}

func findInventory(r *Report, name string) *InventoryItem {
	for i := range r.Inventory {
		if r.Inventory[i].Name == name {
			return &r.Inventory[i]
		}
	}
	return nil
}

func findOptional(r *Report, name string) *OptionalSetting {
	for i := range r.Optional {
		if r.Optional[i].Name == name {
			return &r.Optional[i]
		}
	}
	return nil
}

func findManual(r *Report, id string) *ManualCheck {
	for i := range r.ManualReview {
		if r.ManualReview[i].ID == id {
			return &r.ManualReview[i]
		}
	}
	return nil
}

func findRow(r *Report, policy string) *PolicyRow {
	for i := range r.Policies {
		if r.Policies[i].Policy == policy {
			return &r.Policies[i]
		}
	}
	return nil
}

func findGap(r *Report, check string) *NotEvaluated {
	for i := range r.NotEvaluated {
		if r.NotEvaluated[i].Check == check {
			return &r.NotEvaluated[i]
		}
	}
	return nil
}

func logins(n int) []loginNode {
	nodes := make([]loginNode, n)
	for i := range nodes {
		nodes[i] = loginNode{Login: fmt.Sprintf("user%d", i)}
	}
	return nodes
}

func loginNodes(n int) result[totalNodes[loginNode]] {
	return okResult(totalNodes[loginNode]{TotalCount: n, Nodes: logins(n)})
}

func rawNodes(n int) result[totalNodes[json.RawMessage]] {
	return okResult(totalNodes[json.RawMessage]{TotalCount: n})
}

func specByID(t *testing.T, id string) policySpec {
	t.Helper()
	for _, s := range policySpecs {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("no policy spec %q", id)
	return policySpec{}
}

func policyWith(t *testing.T, id, value, extra string, groups ...orgGroup) policyData {
	t.Helper()
	return policyData{Spec: specByID(t, id), Value: okResult(value), Extra: okResult(extra), Groups: groups}
}

func TestEnterpriseOwnerThresholds(t *testing.T) {
	tests := []struct {
		owners int
		want   Severity
	}{
		{12, severityHigh},
		{7, severityMedium},
		{3, severityNone},
		{1, severityLow},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprintf("%d owners", tc.owners), func(t *testing.T) {
			e := baseEnterprise()
			e.Owners = loginNodes(tc.owners)
			r := evaluate(cloudDeployment(), e)
			f := findFinding(r, "IAM-ENT-OWNERS")
			switch {
			case tc.want == severityNone && f != nil:
				t.Fatalf("unexpected finding: %+v", f)
			case tc.want != severityNone && (f == nil || f.Severity != tc.want):
				t.Fatalf("want %s finding, got %+v", tc.want, f)
			}
			if inv := findInventory(r, "Enterprise owners"); inv == nil || inv.Count != tc.owners {
				t.Errorf("owner inventory = %+v, want count %d", inv, tc.owners)
			}
		})
	}
}

func TestEnforcedEnterprisePolicyValueIsRatedDirectly(t *testing.T) {
	e := baseEnterprise()
	e.Policies = []policyData{policyWith(t, "base-permission", "ADMIN", "")}
	r := evaluate(cloudDeployment(), e)

	f := findFinding(r, "POL-BASE-PERMISSION")
	if f == nil || f.Severity != severityCritical {
		t.Fatalf("an enterprise wide ADMIN base permission must be Critical, got %+v", f)
	}
	row := findRow(r, specByID(t, "base-permission").Title)
	if row == nil || !row.Enforced || row.Status != "Gap" {
		t.Errorf("unexpected policy row: %+v", row)
	}
}

func TestUnenforcedPolicyFallsBackToOrganizationGroups(t *testing.T) {
	e := baseEnterprise()
	e.Policies = []policyData{policyWith(t, "base-permission", noPolicy, "",
		orgGroup{Label: "admin", Severity: severityHigh, Total: 2, Logins: []string{"a", "b"}},
		orgGroup{Label: "write", Severity: severityMedium, Total: 0},
		orgGroup{Label: "read", Severity: severityNone, Total: 9},
	)}
	r := evaluate(cloudDeployment(), e)

	var found []Finding
	for _, f := range r.Findings {
		if f.ID == "POL-BASE-PERMISSION" {
			found = append(found, f)
		}
	}
	if len(found) != 1 {
		t.Fatalf("want one finding (empty and harmless groups are skipped), got %+v", found)
	}
	f := found[0]
	if f.Severity != severityHigh || f.OrgCount != 2 || strings.Join(f.Orgs, ",") != "a,b" {
		t.Errorf("unexpected finding: %+v", f)
	}
	row := findRow(r, specByID(t, "base-permission").Title)
	if row == nil || row.Enforced || row.Status != "Gap" || !strings.Contains(row.Orgs, "admin") {
		t.Errorf("unexpected policy row: %+v", row)
	}
}

func TestOrganizationGroupFailureIsNotEvaluatedNotAGap(t *testing.T) {
	e := baseEnterprise()
	e.Policies = []policyData{policyWith(t, "base-permission", noPolicy, "", orgGroup{Label: "admin", Severity: severityHigh, Err: errForbidden})}
	r := evaluate(cloudDeployment(), e)

	if f := findFinding(r, "POL-BASE-PERMISSION"); f != nil {
		t.Errorf("a failed lookup must not raise a finding: %+v", f)
	}
	row := findRow(r, specByID(t, "base-permission").Title)
	if row == nil || row.Status != "Not evaluated" {
		t.Errorf("unexpected policy row: %+v", row)
	}
	if findGap(r, specByID(t, "base-permission").Title+" (organization level)") == nil {
		t.Errorf("the failure must be listed as not evaluated: %+v", r.NotEvaluated)
	}
}

func TestManagedUsersSkipTwoFactorChecks(t *testing.T) {
	build := func() *enterpriseData {
		e := baseEnterprise()
		e.TFADisabled = loginNodes(5)
		e.Policies = []policyData{policyWith(t, "two-factor-required", noPolicy, "")}
		return e
	}

	managed := evaluate(managedDeployment(), build())
	if findFinding(managed, "IAM-2FA-DISABLED-USERS") != nil {
		t.Error("managed users sign in through the identity provider; GitHub 2FA findings do not apply")
	}
	row := findRow(managed, specByID(t, "two-factor-required").Title)
	if row == nil || row.Status != "N/A" {
		t.Errorf("two-factor policy must be N/A for managed users: %+v", row)
	}

	standard := evaluate(cloudDeployment(), build())
	if f := findFinding(standard, "IAM-2FA-DISABLED-USERS"); f == nil || f.Severity != severityHigh {
		t.Errorf("want a High finding for standard users, got %+v", f)
	}
}

func TestAuditStreamingAndNeverInferringOptInSettings(t *testing.T) {
	paused := "2026-01-01T00:00:00Z"
	tests := []struct {
		name       string
		d          Deployment
		streams    result[[]auditStream]
		wantID     string
		wantSev    Severity
		wantStatus string
	}{
		{"none on cloud", cloudDeployment(), okResult([]auditStream{}), "MON-AUDIT-STREAM-NONE", severityHigh, "Not configured"},
		{"none on server", serverDeployment(), okResult([]auditStream{}), "MON-AUDIT-STREAM-NONE", severityMedium, "Not configured"},
		{"all paused", cloudDeployment(), okResult([]auditStream{{ID: 1, StreamType: "Splunk", Enabled: true, PausedAt: &paused}}), "MON-AUDIT-STREAM-PAUSED", severityHigh, "Not configured"},
		{"partly paused", cloudDeployment(), okResult([]auditStream{
			{ID: 1, StreamType: "Splunk", Enabled: true},
			{ID: 2, StreamType: "S3", Enabled: true, PausedAt: &paused},
		}), "MON-AUDIT-STREAM-PAUSED", severityMedium, "Partially"},
		{"healthy", cloudDeployment(), okResult([]auditStream{{ID: 1, StreamType: "Splunk", Enabled: true}}), "", severityNone, "Enabled"},
		{"cannot read", cloudDeployment(), failResult[[]auditStream](errForbidden), "", severityNone, "Not evaluated"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := baseEnterprise()
			e.AuditStreams = tc.streams
			r := evaluate(tc.d, e)

			opt := findOptional(r, "Audit log streaming")
			if opt == nil || opt.Status != tc.wantStatus {
				t.Errorf("streaming row = %+v, want status %q", opt, tc.wantStatus)
			}
			if tc.wantID == "" {
				if f := findFinding(r, "MON-AUDIT-STREAM-NONE"); f != nil {
					t.Errorf("unexpected finding %+v", f)
				}
				if f := findFinding(r, "MON-AUDIT-STREAM-PAUSED"); f != nil {
					t.Errorf("unexpected finding %+v", f)
				}
			} else if f := findFinding(r, tc.wantID); f == nil || f.Severity != tc.wantSev {
				t.Errorf("want %s finding at %s, got %+v", tc.wantID, tc.wantSev, f)
			}
			if tc.wantStatus == "Not evaluated" && findGap(r, "Audit log streaming") == nil {
				t.Error("an unreadable stream list must be listed as not evaluated")
			}

			// Whatever the streams look like, the source IP and API request toggles
			// have no API: they are never reported as enabled or disabled, only
			// listed for manual review with a link to the audit log event settings.
			for _, id := range []string{manualSourceIP, manualAPIRequests} {
				got := findManual(r, id)
				if got == nil || got.URL != "https://"+tc.d.Host+"/enterprises/acme/settings/audit-log/event_settings" || got.LinkType != linkSettings {
					t.Errorf("%s = %+v, want a manual check linked to the event settings", id, got)
				}
			}
			for _, o := range r.Optional {
				if strings.Contains(o.Name, "source IP") || strings.Contains(o.Name, "API request") {
					t.Errorf("%q has no API and must not be an optional setting", o.Name)
				}
			}
		})
	}
}

func TestOnlyCloudDeploymentsListPackageFirewall(t *testing.T) {
	m := findManual(evaluate(cloudDeployment(), baseEnterprise()), manualPackageFirewall)
	if m == nil || m.URL != "https://github.com/enterprises/acme/settings/policies/package_firewall" {
		t.Errorf("package firewall must be a linked manual check on GitHub Enterprise Cloud: %+v", m)
	}
	if findManual(evaluate(serverDeployment(), baseEnterprise()), manualPackageFirewall) != nil {
		t.Error("package firewall does not exist on GitHub Enterprise Server")
	}
}

func TestAppInstallationSeveritiesAndLabels(t *testing.T) {
	suspended := "2026-02-01T00:00:00Z"
	o := baseOrg("alpha")
	o.Installations = okResult(pageList[installation]{Total: 5, Items: []installation{
		{AppSlug: "org-admin-app", RepositorySelection: "all", Permissions: map[string]string{"organization_administration": "write"}},
		{AppSlug: "repo-admin-app", RepositorySelection: "all", Permissions: map[string]string{"administration": "write"}},
		{AppSlug: "selected-secrets-app", RepositorySelection: "selected", Permissions: map[string]string{"secrets": "write"}},
		{AppSlug: "read-only-app", RepositorySelection: "selected", Permissions: map[string]string{"administration": "read", "contents": "write"}},
		{AppSlug: "old-app", RepositorySelection: "all", Permissions: map[string]string{"administration": "write"}, SuspendedAt: &suspended},
	}})
	r := evaluate(cloudDeployment(), baseEnterprise(), o)

	want := map[Severity]string{severityCritical: "org-admin-app", severityHigh: "repo-admin-app", severityMedium: "selected-secrets-app"}
	got := map[Severity]string{}
	for _, f := range r.Findings {
		if f.ID == "IAM-APP-EXCESSIVE-PERMISSIONS" {
			got[f.Severity] = f.Detail
		}
	}
	if len(got) != len(want) {
		t.Fatalf("findings by severity = %v", got)
	}
	for sev, app := range want {
		if !strings.Contains(got[sev], app) {
			t.Errorf("%s finding should name %s, got %q", sev, app, got[sev])
		}
	}
	for _, detail := range got {
		if strings.Contains(detail, "old-app") || strings.Contains(detail, "read-only-app") {
			t.Errorf("suspended and low-risk installations must not be flagged: %q", detail)
		}
	}

	for name, count := range map[string]int{
		"GitHub App installations (organization level)":                                 5,
		"GitHub App installations with access to all repositories (organization level)": 2,
		"Suspended GitHub App installations (organization level)":                       1,
	} {
		inv := findInventory(r, name)
		if inv == nil || inv.Count != count {
			t.Errorf("%s = %+v, want %d", name, inv, count)
		}
		if inv != nil && !strings.Contains(inv.Detail, "not distinct apps or enterprise ownership") {
			t.Errorf("%s must distinguish installations from ownership: %q", name, inv.Detail)
		}
	}
	if findInventory(r, "GitHub App installations") != nil {
		t.Error("unqualified installation counts could be mistaken for enterprise-owned apps")
	}
	if len(r.Organizations) != 1 || r.Organizations[0].RiskyInstalls != 3 || r.Organizations[0].Installations != 5 {
		t.Errorf("scorecard = %+v", r.Organizations)
	}
}

func TestSameFindingFromManyOrganizationsIsMerged(t *testing.T) {
	var orgs []*orgData
	for _, login := range []string{"zeta", "alpha"} {
		o := baseOrg(login)
		o.Owners = okResult(pageList[loginNode]{Total: 12, Items: logins(12)})
		o.Webhooks = failResult[pageList[webhook]](errForbidden)
		o.Secrets = failResult[pageList[orgSecret]](errNotApplicable)
		orgs = append(orgs, o)
	}
	r := evaluate(cloudDeployment(), baseEnterprise(), orgs...)

	count := 0
	for _, f := range r.Findings {
		if f.ID == "IAM-ORG-OWNERS" {
			count++
			if f.Severity != severityHigh || f.OrgCount != 2 || strings.Join(f.Orgs, ",") != "alpha,zeta" {
				t.Errorf("unexpected merged finding: %+v", f)
			}
		}
	}
	if count != 1 {
		t.Fatalf("want one merged finding, got %d", count)
	}
	if inv := findInventory(r, "Organization owners"); inv == nil || inv.Count != 24 {
		t.Errorf("owner total = %+v, want 24", inv)
	}

	gap := findGap(r, "Organization webhooks")
	if gap == nil || gap.OrgCount != 2 || strings.Join(gap.Orgs, ",") != "alpha,zeta" || gap.Scope != "Organizations" {
		t.Errorf("webhook gap = %+v", gap)
	}
	if !strings.Contains(gap.Reason, "permission denied") {
		t.Errorf("gap reason should explain the cause: %q", gap.Reason)
	}
	for _, g := range r.NotEvaluated {
		if strings.Contains(g.Reason, errNotApplicable.Error()) {
			t.Errorf("not-applicable checks must be silent: %+v", g)
		}
	}
}

func TestActionsNeedsSkipsSettingsTheEnterpriseAlreadyEnforces(t *testing.T) {
	secure := baseEnterprise()
	secure.ActionsPermissions = okResult(enterpriseActionsPermissions{AllowedActions: "selected", ShaPinningRequired: true})
	secure.ActionsWorkflow = okResult(workflowPermissions{DefaultWorkflowPermissions: "read"})
	secure.ActionsForkApproval = okResult(forkApproval{ApprovalPolicy: "all_external_contributors"})
	secure.ActionsForkPrivate = okResult(forkPrivateSettings{})
	if got := actionsNeeds(secure); got != (orgActionsNeeds{}) {
		t.Errorf("a secure enterprise needs no organization reads, got %+v", got)
	}

	loose := baseEnterprise()
	loose.ActionsPermissions = okResult(enterpriseActionsPermissions{AllowedActions: "all"})
	loose.ActionsWorkflow = okResult(workflowPermissions{DefaultWorkflowPermissions: "write"})
	loose.ActionsForkApproval = okResult(forkApproval{ApprovalPolicy: "first_time_contributors"})
	loose.ActionsForkPrivate = okResult(forkPrivateSettings{RunWorkflowsFromForkPullRequests: true})
	want := orgActionsNeeds{Permissions: true, Workflow: true, ForkApproval: true, ForkPrivate: true}
	if got := actionsNeeds(loose); got != want {
		t.Errorf("a permissive enterprise needs every organization read, got %+v", got)
	}
	if got := actionsNeeds(baseEnterprise()); got != want {
		t.Errorf("unreadable enterprise settings must fall back to organization reads, got %+v", got)
	}

	partial := baseEnterprise()
	partial.ActionsPermissions = okResult(enterpriseActionsPermissions{AllowedActions: "selected"})
	if got := actionsNeeds(partial); !got.Permissions {
		t.Error("an enterprise without SHA pinning still needs the organization value")
	}
}

func TestOrganizationActionsIgnoreWhatTheEnterpriseRestricts(t *testing.T) {
	e := baseEnterprise()
	e.ActionsPermissions = okResult(enterpriseActionsPermissions{AllowedActions: "selected"})
	o := baseOrg("alpha")
	o.ActionsPermissions = okResult(orgActionsPermissions{AllowedActions: "all"})
	r := evaluate(cloudDeployment(), e, o)

	if findFinding(r, "CICD-ACTIONS-ALLOW-ALL") != nil {
		t.Error("the enterprise restricts allowed actions, so an organization value must not be judged")
	}
	if f := findFinding(r, "CICD-ACTIONS-SHA-PINNING"); f == nil || f.Severity != severityMedium {
		t.Errorf("SHA pinning is not enforced by the enterprise and must be reported: %+v", f)
	}
}

func TestEnterpriseActionsFindingsOnlyWhenOrganizationsAreNotReviewed(t *testing.T) {
	build := func() *enterpriseData {
		e := baseEnterprise()
		e.ActionsWorkflow = okResult(workflowPermissions{DefaultWorkflowPermissions: "write"})
		return e
	}
	o := baseOrg("alpha")
	o.ActionsWorkflow = okResult(workflowPermissions{DefaultWorkflowPermissions: "write"})

	reviewed := evaluate(cloudDeployment(), build(), o)
	f := findFinding(reviewed, "CICD-TOKEN-DEFAULT-WRITE")
	if f == nil || f.Scope != "Organization alpha" {
		t.Errorf("reviewed organizations should carry the finding, got %+v", f)
	}

	only := evaluateWith(collectOptions{EnterpriseOnly: true}, cloudDeployment(), build())
	f = findFinding(only, "CICD-TOKEN-DEFAULT-WRITE")
	if f == nil || !strings.Contains(f.Scope, "organizations may be stricter") || f.Severity != severityHigh {
		t.Errorf("enterprise only runs must report the enterprise value with a caveat, got %+v", f)
	}
}

func TestSSOCredentialsAreLabelledAsSSOAuthorizedOnly(t *testing.T) {
	o := baseOrg("alpha")
	o.CredAuth = okResult(pageList[credentialAuthorization]{Items: []credentialAuthorization{
		{CredentialType: "Personal access token"},
		{CredentialType: "Personal access token"},
		{CredentialType: "SSH key"},
		{CredentialType: "OAuth app token"},
	}})
	r := evaluate(cloudDeployment(), baseEnterprise(), o)

	ssh := findInventory(r, "SSO-authorized SSH keys (not all SSH or deploy keys)")
	if ssh == nil || ssh.Count != 1 || !strings.Contains(ssh.Detail, "deploy keys are repository level and out of scope") {
		t.Errorf("ssh inventory = %+v", ssh)
	}
	if classic := findInventory(r, "SSO-authorized classic personal access tokens"); classic == nil || classic.Count != 2 {
		t.Errorf("classic token inventory = %+v", classic)
	}
	for _, item := range r.Inventory {
		if item.Name == "SSH keys" || strings.Contains(strings.ToLower(item.Name), "deploy key") && !strings.HasPrefix(item.Name, "SSO-authorized") {
			t.Errorf("unqualified key count %q suggests a complete inventory", item.Name)
		}
	}
	if f := findFinding(r, "IAM-CLASSIC-PAT"); f == nil || f.Severity != severityMedium {
		t.Errorf("classic token finding = %+v", f)
	}
}

func TestOIDCPropertyInclusionCounts(t *testing.T) {
	e := baseEnterprise()
	e.OIDCProperties = okResult([]oidcPropertyInclusion{
		{CustomPropertyName: "environment", InclusionSource: "enterprise"},
		{CustomPropertyName: "team", InclusionSource: "enterprise"},
	})
	o := baseOrg("alpha")
	o.OIDCProperties = okResult([]oidcPropertyInclusion{
		{CustomPropertyName: "environment", InclusionSource: "enterprise"},
		{CustomPropertyName: "cost-center", InclusionSource: "organization"},
	})
	r := evaluate(cloudDeployment(), e, o)

	if inv := findInventory(r, "OIDC custom repository property inclusions (enterprise level)"); inv == nil || inv.Count != 2 {
		t.Errorf("enterprise inclusions = %+v", inv)
	}
	if inv := findInventory(r, "OIDC custom repository property inclusions defined by organizations"); inv == nil || inv.Count != 1 {
		t.Errorf("organization inclusions = %+v, want only the organization-sourced property", inv)
	}
	issuer := findManual(r, manualOIDCIssuer)
	if issuer == nil || issuer.URL != "https://github.com/enterprises/acme/settings/actions/oidc-configuration" || !strings.Contains(issuer.Review, "cloud provider") {
		t.Errorf("the issuer and trust policies have no API and must stay manual: %+v", issuer)
	}

	server := evaluate(serverDeployment(), baseEnterprise())
	if findInventory(server, "OIDC custom repository property inclusions (enterprise level)") != nil {
		t.Error("OIDC property inclusions are not available on GitHub Enterprise Server")
	}
}

func TestWebhookAndPATFindings(t *testing.T) {
	longAgo := "2025-01-01T00:00:00Z"
	recent := "2026-02-20T00:00:00Z"
	expires := "2026-06-01T00:00:00Z"
	o := baseOrg("alpha")
	o.Webhooks = okResult(pageList[webhook]{Total: 3, Items: []webhook{
		hook("http://hooks.example.com/token-in-path", "s3cret", "0"),
		hook("https://hooks.example.com/ok", "", "0"),
		hook("https://hooks.example.com/ok2", "s3cret", "1"),
	}})
	o.PATs = okResult(pageList[patGrant]{Total: 2, Items: []patGrant{
		{RepositorySelection: "all", TokenLastUsedAt: &longAgo, Permissions: map[string]map[string]string{"organization": {"organization_administration": "write"}}},
		{RepositorySelection: "subset", TokenExpiresAt: &expires, TokenLastUsedAt: &recent, Permissions: map[string]map[string]string{"repository": {"contents": "read"}}},
	}})
	r := evaluate(cloudDeployment(), baseEnterprise(), o)

	want := map[string]Severity{
		"MON-WEBHOOK-INSECURE":      severityHigh,
		"MON-WEBHOOK-NO-SECRET":     severityMedium,
		"IAM-PAT-ADMIN-PERMISSIONS": severityHigh,
		"IAM-PAT-NO-EXPIRY":         severityMedium,
		"IAM-PAT-ALL-REPOS":         severityLow,
		"IAM-PAT-STALE":             severityLow,
	}
	for id, sev := range want {
		if f := findFinding(r, id); f == nil || f.Severity != sev {
			t.Errorf("%s = %+v, want %s", id, f, sev)
		}
	}
	if f := findFinding(r, "MON-WEBHOOK-INSECURE"); f != nil && strings.Contains(f.Detail, "token-in-path") {
		t.Errorf("webhook paths may contain secrets and must not be reported: %q", f.Detail)
	}
	if len(r.Organizations) != 1 || r.Organizations[0].Webhooks != 3 || r.Organizations[0].FineGrainedPATs != 2 {
		t.Errorf("scorecard = %+v", r.Organizations)
	}
}

func hook(url, secret, insecure string) webhook {
	h := webhook{Active: true}
	h.Config.URL, h.Config.Secret, h.Config.InsecureSSL = url, secret, flexString(insecure)
	return h
}

func TestRulesetCoverageFindings(t *testing.T) {
	list := repos(true, repo("one", "main", false), repo("two", "trunk", false), repo("old", "main", true))
	build := func(rulesets ...Ruleset) *orgData {
		o := baseOrg("alpha")
		o.Repos = rawNodes(3)
		o.Archived = rawNodes(1)
		o.RepoListed = true
		o.RepoList = list
		o.RepoProps = okResult(propListing{})
		o.Rulesets = okResult(totalNodes[Ruleset]{TotalCount: len(rulesets), Nodes: rulesets})
		return o
	}

	t.Run("full proven coverage raises nothing", func(t *testing.T) {
		r := evaluate(cloudDeployment(), baseEnterprise(), build(
			newRuleset(t, rsOpts{Name: "default branches", NameInclude: allRepos, RefInclude: []string{"~DEFAULT_BRANCH"}})))
		for _, id := range []string{"POL-RULESET-NO-COVERAGE", "POL-RULESET-LOW-COVERAGE", "POL-RULESET-COVERAGE-UNKNOWN"} {
			if f := findFinding(r, id); f != nil {
				t.Errorf("unexpected %s: %+v", id, f)
			}
		}
		card := r.Organizations[0]
		if !card.CoverageKnown || card.DefaultBranchPct != 100 {
			t.Errorf("scorecard = %+v, want fully proven coverage of the 2 non-archived repositories", card)
		}
	})

	t.Run("no rulesets is a confirmed gap", func(t *testing.T) {
		r := evaluate(cloudDeployment(), baseEnterprise(), build())
		if f := findFinding(r, "POL-RULESET-NO-COVERAGE"); f == nil || f.Severity != severityMedium || !strings.Contains(f.Detail, "2 repositories evaluated (archived excluded)") {
			t.Errorf("want a Medium gap evaluated over non-archived repositories, got %+v", f)
		}
	})

	t.Run("partial coverage is low", func(t *testing.T) {
		r := evaluate(cloudDeployment(), baseEnterprise(), build(
			newRuleset(t, rsOpts{Name: "main only", NameInclude: allRepos, RefInclude: []string{"refs/heads/main"}})))
		if f := findFinding(r, "POL-RULESET-LOW-COVERAGE"); f != nil {
			t.Errorf("1 of 2 is 50%%, not below the threshold: %+v", f)
		}
		if r.Organizations[0].DefaultBranchPct != 50 {
			t.Errorf("proven percent = %v, want 50", r.Organizations[0].DefaultBranchPct)
		}
	})

	t.Run("an unknown repository is never reported as a gap", func(t *testing.T) {
		unknown := repos(true, repo("one", "main", false), repo("mystery", "", false))
		o := build(newRuleset(t, rsOpts{Name: "main only", NameInclude: allRepos, RefInclude: []string{"refs/heads/main"}}))
		o.RepoList = unknown
		r := evaluate(cloudDeployment(), baseEnterprise(), o)
		if f := findFinding(r, "POL-RULESET-NO-COVERAGE"); f != nil {
			t.Errorf("unknown default branches must not be a confirmed gap: %+v", f)
		}
		if f := findFinding(r, "POL-RULESET-COVERAGE-UNKNOWN"); f == nil || f.Severity != severityInfo {
			t.Errorf("want an Info finding for the unknown coverage, got %+v", f)
		}
		if r.Organizations[0].CoverageKnown {
			t.Error("coverage with unknown repositories must not be flagged as fully known")
		}
	})

	t.Run("a truncated repository list is unknown", func(t *testing.T) {
		o := build()
		o.RepoList = repos(false, repo("one", "main", false))
		r := evaluate(cloudDeployment(), baseEnterprise(), o)
		if findFinding(r, "POL-RULESET-NO-COVERAGE") != nil {
			t.Error("an incomplete repository list cannot prove a gap")
		}
	})
}

func TestEnterpriseRulesetsAreInventoriedAndBypassIsFlagged(t *testing.T) {
	e := baseEnterprise()
	bypass := []map[string]interface{}{{"repositoryRoleName": "write", "bypassMode": "ALWAYS"}}
	e.Rulesets = okResult(totalNodes[Ruleset]{TotalCount: 2, Nodes: []Ruleset{
		newRuleset(t, rsOpts{Name: "baseline", Source: sourceEnterprise, NameInclude: allRepos, RefInclude: []string{"~DEFAULT_BRANCH"}, Bypass: bypass}),
		newRuleset(t, rsOpts{Name: "trial", Source: sourceEnterprise, Enforcement: "EVALUATE", NameInclude: allRepos, RefInclude: []string{"~DEFAULT_BRANCH"}}),
	}})
	r := evaluate(cloudDeployment(), e)

	if inv := findInventory(r, "Enterprise rulesets"); inv == nil || inv.Count != 2 || !strings.Contains(inv.Detail, "1 active, 1 evaluate, 0 disabled") {
		t.Errorf("ruleset inventory = %+v", inv)
	}
	if f := findFinding(r, "POL-RULESET-BYPASS"); f == nil || f.Severity != severityMedium {
		t.Errorf("an always-on write role bypass must be Medium, got %+v", f)
	}
	if findFinding(r, "POL-RULESET-NONE") != nil {
		t.Error("an active enterprise ruleset exists")
	}

	empty := baseEnterprise()
	empty.Rulesets = okResult(totalNodes[Ruleset]{})
	if findFinding(evaluate(cloudDeployment(), empty), "POL-RULESET-NONE") == nil {
		t.Error("no enterprise rulesets must be reported")
	}
}

func TestLicensePolicyIsEvaluatedSeparatelyFromSeats(t *testing.T) {
	e := baseEnterprise()
	e.Licenses = okResult(consumedLicenses{TotalSeatsConsumed: 95, TotalSeatsPurchased: 100})
	e.LicensePolicy = okResult(licensePolicy{})
	r := evaluate(cloudDeployment(), e)

	if f := findFinding(r, "MON-LICENSE-NEAR-LIMIT"); f == nil {
		t.Error("seat usage of 95% must be flagged")
	}
	if f := findFinding(r, "MON-LICENSE-POLICY-EMPTY"); f == nil || f.Severity != severityLow {
		t.Errorf("an empty license policy must be flagged: %+v", f)
	}
	if opt := findOptional(r, "License compliance policy"); opt == nil || opt.Status != "Not configured" {
		t.Errorf("license policy row = %+v", opt)
	}

	var policy licensePolicy
	if err := json.Unmarshal([]byte(`{"licenses":{"allowed":[{"spdx_id":"MIT"},{"spdx_id":"Apache-2.0"}]},"packages":[{"package_manager":"npm","name":"left-pad","action":"allow"}]}`), &policy); err != nil {
		t.Fatal(err)
	}
	e.LicensePolicy = okResult(policy)
	r = evaluate(cloudDeployment(), e)
	if opt := findOptional(r, "License compliance policy"); opt == nil || opt.Status != "Enabled" || !strings.Contains(opt.Detail, "2 allowed licenses, 1 package exceptions") {
		t.Errorf("license policy row = %+v", opt)
	}
	if inv := findInventory(r, "License compliance policy: allowed licenses"); inv == nil || inv.Count != 2 {
		t.Errorf("license inventory = %+v", inv)
	}

	if findOptional(evaluate(serverDeployment(), baseEnterprise()), "License compliance policy") != nil {
		t.Error("the license compliance policy endpoint is not available on GitHub Enterprise Server")
	}
}

func TestChecklistFollowsTheDeployment(t *testing.T) {
	links := siteLinks{Host: "github.com", Enterprise: "acme"}
	controls := func(d Deployment) string {
		var names []string
		for _, item := range manualChecklist(d, links, nil) {
			names = append(names, item.Control)
		}
		return strings.Join(names, "\n")
	}

	cloud := controls(cloudDeployment())
	for _, want := range []string{"Package firewall", "Require SAML single sign-on", "Enterprise level Actions OIDC issuer", "Audit log: include source IP addresses", "Audit log: API request events", "Deploy keys and SSH keys"} {
		if !strings.Contains(cloud, want) {
			t.Errorf("GHEC checklist is missing %q", want)
		}
	}
	if strings.Contains(cloud, "SCIM provisioning health") {
		t.Error("SCIM health applies to managed users only")
	}

	managed := controls(managedDeployment())
	if !strings.Contains(managed, "SCIM provisioning health") || strings.Contains(managed, "Require SAML single sign-on") {
		t.Errorf("managed checklist is wrong:\n%s", managed)
	}

	server := controls(serverDeployment())
	if strings.Contains(server, "Package firewall") || strings.Contains(server, "Enterprise-owned GitHub Apps") {
		t.Errorf("cloud-only controls must not appear for GHES:\n%s", server)
	}
	if !strings.Contains(server, "Authentication method, built-in accounts and site administrators") {
		t.Errorf("GHES checklist is missing the server controls:\n%s", server)
	}

	ids := map[string]bool{}
	for _, entry := range manualChecklistEntries {
		if entry.Item.ID == "" || ids[entry.Item.ID] {
			t.Errorf("checklist IDs must be unique and set: %q", entry.Item.ID)
		}
		ids[entry.Item.ID] = true
	}
	for _, item := range manualChecklist(cloudDeployment(), links, nil) {
		text := strings.ToLower(item.Control + " " + item.Review)
		if strings.Contains(text, "sample") {
			t.Errorf("the checklist must not ask for repository sampling: %q", item.Control)
		}
		if item.Where == "" || item.Review == "" || item.Reason == "" {
			t.Errorf("incomplete checklist item: %+v", item)
		}
		for _, sentence := range strings.Split(item.Reason, ". ") {
			if strings.Contains(item.Review, strings.TrimSuffix(sentence, ".")) {
				t.Errorf("%s repeats its reason in the review text: %q", item.ID, sentence)
			}
		}
		if (item.URL == "") != (item.LinkType == linkExternal) {
			t.Errorf("only checks outside GitHub may have no link: %+v", item)
		}
	}
}

func TestManualReviewLinksAndAppendixDedupe(t *testing.T) {
	r := evaluate(cloudDeployment(), baseEnterprise())
	listed := map[string]bool{}
	for _, m := range r.ManualReview {
		listed[m.ID] = true
		if m.Reason == "" {
			t.Errorf("%s: a raised manual check needs a reason", m.ID)
		}
	}
	for _, id := range []string{manualSourceIP, manualAPIRequests, manualPackageFirewall, manualOIDCIssuer, manualEnterpriseApps} {
		if !listed[id] {
			t.Errorf("%s must be under Requires manual review on GHEC", id)
		}
	}
	if m := findManual(r, manualEnterpriseApps); m == nil || m.URL != "https://github.com/enterprises/acme/settings/apps" {
		t.Errorf("enterprise apps link = %+v", m)
	}
	for _, item := range r.Checklist {
		if listed[item.ID] {
			t.Errorf("%s is listed twice (Requires manual review and Appendix A)", item.ID)
		}
	}
	if len(r.Checklist) == 0 {
		t.Error("the remaining manual controls must stay in the appendix")
	}

	// Data residency: settings links use the tenant host; the IP ranges come
	// from the tenant's API host.
	dr := evaluate(managedDeployment(), baseEnterprise())
	if m := findManual(dr, manualSourceIP); m == nil || m.URL != "https://octo.ghe.com/enterprises/acme/settings/audit-log/event_settings" {
		t.Errorf("data residency link = %+v", m)
	}
	for _, item := range dr.Checklist {
		if item.ID == "github-ip-ranges" && item.URL != "https://api.octo.ghe.com/meta" {
			t.Errorf("data residency meta link = %q", item.URL)
		}
	}

	// GHES: appliance controls link to the Management Console.
	server := evaluate(serverDeployment(), baseEnterprise())
	console := 0
	for _, item := range server.Checklist {
		if item.LinkType == linkConsole {
			console++
			if item.URL != "https://ghes.example.com/setup" {
				t.Errorf("console link = %q", item.URL)
			}
		}
	}
	if console == 0 {
		t.Error("GHES checks must link to the Management Console")
	}
	if got := (siteLinks{Host: "ghes.example.com"}).metaURL(); got != "https://ghes.example.com/api/v3/meta" {
		t.Errorf("GHES meta URL = %q", got)
	}

	// The slug is escaped in links.
	if got := (siteLinks{Host: "github.com", Enterprise: "a b/c"}).settingsURL("security"); got != "https://github.com/enterprises/a%20b%2Fc/settings/security" {
		t.Errorf("escaped link = %q", got)
	}
}

func TestOptionalStatusTones(t *testing.T) {
	for status, want := range map[string]statusTone{
		statusEnabled: toneGood, statusNotConfigured: toneWarn, statusPartially: toneWarn, statusNotEvaluated: toneUnknown, "Other": toneNeutral,
	} {
		if got := optionalTone(status); got != want {
			t.Errorf("optionalTone(%q) = %v, want %v", status, got, want)
		}
	}
}

func TestTerminalManualReviewIncludesExternalSteps(t *testing.T) {
	var out bytes.Buffer
	pterm.SetDefaultOutput(&out)
	t.Cleanup(func() { pterm.SetDefaultOutput(os.Stdout) })
	e := baseEnterprise()
	e.SCIM = failResult[scimList](errForbidden)
	if err := PrintTerminalSummary(evaluate(managedDeployment(), e), 15); err != nil {
		t.Fatal(err)
	}
	_, manual, ok := strings.Cut(out.String(), "Requires manual review")
	if !ok {
		t.Fatalf("missing manual review section: %s", out.String())
	}
	for _, want := range []string{
		"https://octo.ghe.com/enterprises/acme/settings/actions/oidc-configuration",
		"Confirm trust policies with each cloud provider",
		"identity provider's provisioning logs",
	} {
		if !strings.Contains(manual, want) {
			t.Errorf("missing %q in terminal manual review: %s", want, manual)
		}
	}
}

func TestReportRendering(t *testing.T) {
	e := baseEnterprise()
	e.Owners = loginNodes(12)
	e.AuditStreams = okResult([]auditStream{})
	e.IPEnabled = okResult("ENABLED")
	o := baseOrg("alpha")
	o.Webhooks = failResult[pageList[webhook]](errForbidden)
	r := evaluate(cloudDeployment(), e, o)

	md := RenderMarkdown(r)
	for _, want := range []string{
		"# GitHub policy review: acme",
		"## Executive summary",
		"Audit log streaming is not configured",
		"| Audit log streaming | 🟡 Not configured |",
		"| IP allow list (enterprise) | 🟢 Enabled |",
		"## Requires manual review",
		"[https://github.com/enterprises/acme/settings/audit-log/event_settings](https://github.com/enterprises/acme/settings/audit-log/event_settings)",
		"Appendix",
		"Organization webhooks",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown is missing %q", want)
		}
	}
	if strings.Contains(md, "Manual check") {
		t.Error("manual checks must not appear in the optional settings table")
	}
	optional, manual, appendix := strings.Index(md, "## Optional"), strings.Index(md, "## Requires manual review"), strings.Index(md, "## Appendix A")
	if !(optional < manual && manual < appendix) {
		t.Error("Requires manual review must follow the optional settings and precede the appendix")
	}
	if strings.Count(md, "**Audit log: include source IP addresses (source IP disclosure)**") != 1 {
		t.Error("a manual check must be listed once")
	}
	if strings.Index(md, "More than 10 owners") > strings.Index(md, "Audit log streaming is not configured") {
		t.Error("findings of equal severity must be ordered by ID (IAM before MON)")
	}

	raw, err := RenderJSON(r)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Findings []struct {
			ID       string `json:"id"`
			Severity string `json:"severity"`
		} `json:"findings"`
		Summary struct {
			Counts map[string]int `json:"findingsBySeverity"`
		} `json:"summary"`
		Optional []map[string]interface{} `json:"optionalSettings"`
		Manual   []struct {
			ID       string `json:"id"`
			URL      string `json:"url"`
			LinkType string `json:"linkType"`
		} `json:"manualReview"`
		Checklist []json.RawMessage `json:"manualReviewChecklist"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("JSON output is invalid: %v", err)
	}
	if len(decoded.Findings) == 0 || decoded.Findings[0].Severity != "High" {
		t.Errorf("severities must be rendered as names: %+v", decoded.Findings)
	}
	if decoded.Summary.Counts["High"] < 2 || len(decoded.Checklist) == 0 || len(decoded.Manual) == 0 {
		t.Errorf("summary, manual review or checklist missing: %+v", decoded)
	}
	for _, m := range decoded.Manual {
		if m.ID == "" || m.LinkType == "" || (m.URL == "" && m.LinkType != linkExternal) {
			t.Errorf("manual review entries need an id, link type and URL: %+v", m)
		}
	}
	for _, o := range decoded.Optional {
		if _, ok := o["source"]; ok {
			t.Error("optional settings no longer carry a source")
		}
		if s, _ := o["status"].(string); strings.ContainsAny(s, "🟢🟡⚪\x1b") {
			t.Errorf("JSON statuses must be plain: %q", s)
		}
	}
	if r.countAtOrAbove(severityHigh) != decoded.Summary.Counts["High"]+decoded.Summary.Counts["Critical"] {
		t.Error("countAtOrAbove disagrees with the summary")
	}
}

func TestPDFContinuesOversizedTableRows(t *testing.T) {
	r := evaluate(cloudDeployment(), baseEnterprise())
	r.Inventory = []InventoryItem{{Name: "Long inventory entry", Detail: strings.Repeat("Detail line\n", 120) + "ENDROW"}}
	f := buildPDF(r)
	f.SetCompression(false)
	var data bytes.Buffer
	if err := f.Output(&data); err != nil {
		t.Fatal(err)
	}
	// The UTF-8 font encodes page text as UTF-16BE in the PDF content stream.
	if !bytes.Contains(data.Bytes(), []byte("\x00E\x00N\x00D\x00R\x00O\x00W")) {
		t.Error("the last line of a multi-page table row was lost")
	}
}

func TestPDFReport(t *testing.T) {
	e := baseEnterprise()
	e.Owners = loginNodes(12)
	e.AuditStreams = okResult([]auditStream{})
	r := evaluate(cloudDeployment(), e, baseOrg("alpha"))
	// Long, unbreakable and unsupported text must wrap or be replaced, not break the layout.
	r.Findings = append(r.Findings, Finding{
		ID: "TEST-LONG", Domain: domainPolicy, Severity: severityLow, Scope: "Enterprise",
		Title:  "Ruleset 🚀 " + strings.Repeat("unbreakable-", 30),
		Detail: strings.Repeat("A long detail sentence that wraps across lines. ", 60),
	})

	f := buildPDF(r)
	if f.Err() {
		t.Fatalf("PDF build failed: %v", f.Error())
	}
	if f.PageCount() < 5 {
		t.Errorf("expected a multi-page report, got %d page(s)", f.PageCount())
	}
	data, err := RenderPDF(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte("%PDF-")) || !bytes.Contains(data[len(data)-32:], []byte("%%EOF")) {
		t.Error("output is not a complete PDF")
	}
	if !bytes.Contains(data, []byte("(https://github.com/enterprises/acme/settings/audit-log/event_settings)")) {
		t.Error("the manual review link must be a clickable URI annotation")
	}
	if !bytes.Contains(data, []byte("/Outlines")) {
		t.Error("the PDF needs bookmarks for its sections")
	}
	if got := pdfSafe("ok → 🚀"); got != "ok → ?" {
		t.Errorf("pdfSafe = %q", got)
	}

	for d, uri := range map[string]string{
		kindGHES:   "(https://ghes.example.com/setup)",
		kindGHECDR: "(https://octo.ghe.com/enterprises/acme/settings/audit-log/event_settings)",
	} {
		dep := serverDeployment()
		if d == kindGHECDR {
			dep = managedDeployment()
		}
		data, err := RenderPDF(evaluate(dep, baseEnterprise()))
		if err != nil || !bytes.Contains(data, []byte(uri)) {
			t.Errorf("%s PDF must link %s (error %v)", d, uri, err)
		}
	}
}

func TestPartialRunsAreNoted(t *testing.T) {
	e := baseEnterprise()
	e.ViewerIsAdmin = false
	e.OrgCount = 5
	r := evaluate(cloudDeployment(), e, baseOrg("alpha"))

	joined := strings.Join(r.Metadata.Notes, "\n")
	for _, want := range []string{"not an enterprise owner", "Only 1 of 5 organizations were reviewed"} {
		if !strings.Contains(joined, want) {
			t.Errorf("notes are missing %q: %q", want, joined)
		}
	}
	if r.Metadata.OrgsReviewed != 1 || r.Metadata.OrgsTotal != 5 {
		t.Errorf("metadata = %+v", r.Metadata)
	}
}
