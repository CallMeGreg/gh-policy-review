package cmd

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
)

// total adds n to a cross-organization inventory line. The optional detail
// explains what the number does and does not cover.
func (b *builder) total(domain Domain, name string, n int, detail ...string) {
	item, ok := b.totals[name]
	if !ok {
		item = &InventoryItem{Domain: domain, Name: name}
		if len(detail) > 0 {
			item.Detail = detail[0]
		}
		b.totals[name] = item
		b.totalOrder = append(b.totalOrder, name)
	}
	item.Count += n
}

// flushTotals publishes the cross-organization sums into the inventory.
func (b *builder) flushTotals() {
	if len(b.orgs) == 0 {
		return
	}
	scope := fmt.Sprintf("%d organization(s) reviewed", len(b.orgs))
	for _, name := range b.totalOrder {
		item := *b.totals[name]
		item.Scope = scope
		b.report.Inventory = append(b.report.Inventory, item)
	}
}

func countOf(r result[totalNodes[json.RawMessage]]) (int, bool) {
	if !r.ok() {
		return 0, false
	}
	return r.Value.TotalCount, true
}

// evalOrg evaluates everything collected for one organization.
func (b *builder) evalOrg(o *orgData) {
	login := o.Org.Login
	card := b.scorecard(login)
	gap := func(check string, err error) { b.gap(check, login, err) }

	if n, ok := countOf(o.Members); ok {
		card.Members = n
		b.total(domainIdentity, "Organization members", n)
	} else {
		gap("Organization members", o.Members.Err)
	}
	if n, ok := countOf(o.Repos); ok {
		card.Repositories = n
		b.total(domainPolicy, "Repositories (names only, not inspected)", n)
	} else {
		gap("Repository count", o.Repos.Err)
	}
	if n, ok := countOf(o.Teams); ok {
		b.total(domainIdentity, "Teams", n)
	} else {
		gap("Teams", o.Teams.Err)
	}

	b.evalOrgOwners(o, card)
	b.evalOrgOutside(o, card)
	b.evalOrgNetworkAccess(o)
	b.evalOrgRoles(o)
	b.evalOrgRulesets(o)
	b.evalOrgActions(o)
	b.evalOrgRunners(o, card)
	b.evalOrgOIDC(o)
	b.evalOrgSecrets(o)
	b.evalInstallations(o, card)
	b.evalPATs(o, card)
	b.evalCredentialAuthorizations(o)
	b.evalWebhooks(o, card)
}

func (b *builder) evalOrgOwners(o *orgData, card *OrgScorecard) {
	login := o.Org.Login
	if !o.Owners.ok() {
		b.gap("Organization owners", login, o.Owners.Err)
		return
	}
	n := o.Owners.Value.Total
	card.Owners = n
	b.total(domainIdentity, "Organization owners", n)
	if sev, title := ownerSeverity(n); sev > severityNone {
		detail := fmt.Sprintf("%d owners", n)
		if n == 1 && len(o.Owners.Value.Items) > 0 {
			detail = "only " + o.Owners.Value.Items[0].Login
		} else if n > 1 {
			detail += ": " + joinLimited(loginList(o.Owners.Value.Items), 10)
		}
		b.orgIssue("IAM-ORG-OWNERS", domainIdentity, sev, title+" in the organization",
			"Keep the owner role to a small group and use custom organization roles or teams for delegated administration; keep at least two owners for continuity.", login, detail)
	}
}

func (b *builder) evalOrgOutside(o *orgData, card *OrgScorecard) {
	login := o.Org.Login
	if b.d.managedUsers() {
		return
	}
	n, ok := countOf(o.Outside)
	if !ok {
		b.gap("Outside collaborators", login, o.Outside.Err)
		return
	}
	card.OutsideCollabs = n
	b.total(domainIdentity, "Outside collaborators", n)
	sev, title := severityNone, ""
	switch {
	case n > 25:
		sev, title = severityMedium, "More than 25 outside collaborators"
	case n > 10:
		sev, title = severityLow, "More than 10 outside collaborators"
	}
	if sev > severityNone {
		b.orgIssue("IAM-OUTSIDE-COLLABORATORS", domainIdentity, sev, title,
			"Review outside collaborators regularly, prefer enterprise membership or GitHub Apps, and remove access that is no longer needed.", login, fmt.Sprintf("%d outside collaborators", n))
	}
}

// evalOrgNetworkAccess covers IP allow lists, notification restrictions and SAML.
func (b *builder) evalOrgNetworkAccess(o *orgData) {
	e, d := b.ent, b.d
	login := o.Org.Login
	entIP := e.IPEnabled.ok() && e.IPEnabled.Value == "ENABLED"
	if !entIP && !d.managedUsers() {
		switch {
		case !o.IPEnabled.ok():
			b.gap("IP allow list", login, o.IPEnabled.Err)
		case o.IPEnabled.Value != "ENABLED":
			b.orgIssue("IAM-IP-ALLOWLIST-OFF", domainIdentity, severityLow, "IP allow list is not enabled",
				"Enable an IP allow list at the enterprise or organization level to restrict access to known networks.", login, "")
		default:
			var broad []string
			if o.IPEntries.ok() {
				for _, entry := range o.IPEntries.Value.Nodes {
					if entry.IsActive && broadIPEntry(entry.AllowListValue) {
						broad = append(broad, entry.AllowListValue)
					}
				}
			}
			if len(broad) > 0 {
				b.orgIssue("IAM-IP-ALLOWLIST-BROAD", domainIdentity, severityHigh, "IP allow list contains very broad ranges",
					"Replace broad ranges with specific egress addresses.", login, joinLimited(broad, 6))
			}
		}
	}

	entNotify := e.Notify.ok() && e.Notify.Value == "ENABLED"
	if !entNotify {
		switch {
		case !o.Notify.ok():
			b.gap("Email notification restriction", login, o.Notify.Err)
		case o.Notify.Value != "ENABLED":
			b.orgIssue("POL-NOTIFICATION-RESTRICTION", domainPolicy, severityLow,
				"Email notifications are not restricted to verified domains",
				"Restrict notification delivery to verified or approved domains.", login, "")
		}
	}

	entSAML := e.SAML.ok() && e.SAML.Value != nil
	samlGroupsUsable := len(e.SAMLGroups) > 0 && firstGroupError(e.SAMLGroups) == nil
	if !d.managedUsers() && !d.isGHES() && !entSAML && e.SAML.ok() && !samlGroupsUsable {
		switch {
		case !o.SAML.ok():
			b.gap("Organization SAML single sign-on", login, o.SAML.Err)
		case o.SAML.Value == nil:
			b.orgIssue("IAM-SAML-ORGS", domainIdentity, severityHigh, "SAML SSO not configured",
				"Configure SAML single sign-on at the enterprise or organization level and enforce it.", login, "")
		}
	}

	if !d.isGHES() && !d.EMU {
		if o.SCIM.ok() {
			b.total(domainIdentity, "SCIM provisioned users (organization level)", o.SCIM.Value.TotalResults)
		} else if httpStatus(o.SCIM.Err) != 404 {
			b.gap("SCIM provisioning", login, o.SCIM.Err)
		}
	}
}

func (b *builder) evalOrgRoles(o *orgData) {
	login := o.Org.Login
	if !o.OrgRoles.ok() {
		if httpStatus(o.OrgRoles.Err) != 404 {
			b.gap("Organization roles", login, o.OrgRoles.Err)
		}
		return
	}
	custom := 0
	for _, r := range o.OrgRoles.Value.Roles {
		if strings.EqualFold(r.Source, "Organization") {
			custom++
		}
	}
	b.total(domainIdentity, "Custom organization roles", custom)
}

func (b *builder) evalOrgRulesets(o *orgData) {
	login := o.Org.Login
	if !o.Rulesets.ok() {
		b.gap("Organization rulesets", login, o.Rulesets.Err)
		return
	}
	own := 0
	var issues []string
	worst := severityNone
	for _, r := range o.Rulesets.Value.Nodes {
		if r.sourceLevel() != sourceOrganization {
			continue
		}
		own++
		b.report.Rulesets.Rulesets = append(b.report.Rulesets.Rulesets, summarizeRuleset(r, sourceOrganization, login))
		for _, issue := range rulesetBypassIssues(r) {
			issues = append(issues, fmt.Sprintf("%s: %s", r.Name, issue.Detail))
			if issue.Severity > worst {
				worst = issue.Severity
			}
		}
	}
	b.total(domainPolicy, "Organization rulesets", own)
	if worst > severityNone {
		b.orgIssue("POL-RULESET-BYPASS", domainPolicy, worst, "Organization rulesets can always be bypassed by broad actors",
			"Keep ruleset bypass lists short and use \"for pull requests only\" bypass instead of always allowing bypass.", login, joinLimited(issues, 4))
	}
}

func (b *builder) evalOrgActions(o *orgData) {
	login := o.Org.Login
	skipAllowed, skipSha := enterpriseRestrictsActions(b.ent)
	view := actionsView{
		Perms: mapResult(o.ActionsPermissions, func(p orgActionsPermissions) actionsPerm {
			return actionsPerm{Allowed: p.AllowedActions, ShaPinning: p.ShaPinningRequired}
		}),
		Workflow: o.ActionsWorkflow, Selected: o.ActionsSelected, Approval: o.ActionsForkApproval, Fork: o.ActionsForkPrivate,
	}
	issues, gaps := actionIssues(view, skipAllowed, skipSha)
	for _, g := range gaps {
		b.gap(g.Check, login, g.Err)
	}
	for _, i := range issues {
		b.orgIssue(i.ID, i.Domain, i.Severity, i.Title, i.Recommendation, login, i.Detail)
	}
}

func (b *builder) evalOrgRunners(o *orgData, card *OrgScorecard) {
	login := o.Org.Login
	issues, gaps, stats := runnerIssues(runnerView{Level: "organization", Groups: o.RunnerGroups, Runners: o.Runners, Hosted: o.HostedRunners, Network: o.NetworkCfgs})
	for _, g := range gaps {
		b.gap(g.Check, login, g.Err)
	}
	for _, i := range issues {
		b.orgIssue(i.ID, i.Domain, i.Severity, i.Title, i.Recommendation, login, i.Detail)
	}
	card.SelfHostedRunners = stats.SelfHosted
	if o.Runners.ok() {
		b.total(domainNetwork, "Self-hosted runners", stats.SelfHosted)
	}
	if o.RunnerGroups.ok() {
		b.total(domainNetwork, "Runner groups (excluding inherited)", stats.Groups)
	}
	if o.HostedRunners.ok() {
		b.total(domainNetwork, "GitHub-hosted larger runners", stats.Hosted)
	}
	if o.NetworkCfgs.ok() {
		b.total(domainNetwork, "Hosted compute network configurations", stats.Network)
	}
}

func (b *builder) evalOrgOIDC(o *orgData) {
	login := o.Org.Login
	if o.OIDCProperties.ok() {
		orgDefined := 0
		for _, p := range o.OIDCProperties.Value {
			if strings.EqualFold(p.InclusionSource, "organization") {
				orgDefined++
			}
		}
		b.total(domainCICD, "OIDC custom repository property inclusions defined by organizations", orgDefined,
			"Properties an organization adds to its own OIDC tokens; enterprise level inclusions are counted in the enterprise inventory")
	} else {
		b.gap("OIDC custom property inclusions", login, o.OIDCProperties.Err)
	}
	if !o.OIDC.ok() {
		b.gap("Actions OIDC subject claim template", login, o.OIDC.Err)
		return
	}
	keys := o.OIDC.Value.IncludeClaimKeys
	switch {
	case len(keys) == 0:
		b.orgIssue("CICD-OIDC-DEFAULT-SUB", domainCICD, severityLow, "OIDC subject claim is not customized",
			"Customize the OIDC subject claim to include the repository and, where possible, the environment or job workflow, and use these claims in cloud trust policies.", login, "")
	case !containsFold(keys, "repo"):
		b.orgIssue("CICD-OIDC-NO-REPO", domainCICD, severityMedium, "The OIDC subject claim does not include the repository",
			"Include the repo claim so cloud trust policies can be limited to specific repositories.", login, "claims: "+strings.Join(keys, ", "))
	}
}

func containsFold(list []string, want string) bool {
	for _, item := range list {
		if strings.EqualFold(item, want) {
			return true
		}
	}
	return false
}

func (b *builder) evalOrgSecrets(o *orgData) {
	login := o.Org.Login
	if o.Secrets.ok() {
		all := 0
		for _, s := range o.Secrets.Value.Items {
			if s.Visibility == "all" {
				all++
			}
		}
		b.total(domainCICD, "Organization Actions secrets", o.Secrets.Value.Total)
		if all > 0 {
			b.orgIssue("CICD-ORG-SECRETS-ALL", domainCICD, severityLow, "Organization Actions secrets are shared with all repositories",
				"Limit organization secrets to the repositories that need them (selected repositories).", login, fmt.Sprintf("%d secrets", all))
		}
	} else {
		b.gap("Organization Actions secrets", login, o.Secrets.Err)
	}
	if o.Variables.ok() {
		b.total(domainCICD, "Organization Actions variables", o.Variables.Value.TotalCount)
	} else {
		b.gap("Organization Actions variables", login, o.Variables.Err)
	}
}

// -----------------------------------------------------------------------------
// GitHub App installations
// -----------------------------------------------------------------------------

var (
	orgAdminPermissions = map[string]bool{
		"organization_administration":           true,
		"enterprise_administration":             true,
		"enterprise_organization_installations": true,
		"organization_custom_org_roles":         true,
		"organization_custom_roles":             true,
	}
	repoAdminPermissions = map[string]bool{
		"administration":                      true,
		"members":                             true,
		"organization_personal_access_tokens": true,
		"organization_secrets":                true,
		"organization_self_hosted_runners":    true,
		"organization_hooks":                  true,
		"secrets":                             true,
		"workflows":                           true,
		"repository_hooks":                    true,
	}
)

func canWrite(level string) bool { return level == "write" || level == "admin" }

// installationRisk grades an app installation's permissions.
func installationRisk(in installation) (Severity, []string) {
	var orgPerms, repoPerms []string
	for name, level := range in.Permissions {
		if !canWrite(level) {
			continue
		}
		switch {
		case orgAdminPermissions[name]:
			orgPerms = append(orgPerms, name)
		case repoAdminPermissions[name]:
			repoPerms = append(repoPerms, name)
		}
	}
	sort.Strings(orgPerms)
	sort.Strings(repoPerms)
	switch {
	case len(orgPerms) > 0:
		return severityCritical, append(orgPerms, repoPerms...)
	case len(repoPerms) > 0 && in.RepositorySelection == "all":
		return severityHigh, repoPerms
	case len(repoPerms) > 0:
		return severityMedium, repoPerms
	}
	return severityNone, nil
}

func (b *builder) evalInstallations(o *orgData, card *OrgScorecard) {
	login := o.Org.Login
	if !o.Installations.ok() {
		b.gap("GitHub App installations", login, o.Installations.Err)
		return
	}
	byLevel := map[Severity][]string{}
	suspended, all := 0, 0
	for _, in := range o.Installations.Value.Items {
		if in.SuspendedAt != nil {
			suspended++
			continue
		}
		if in.RepositorySelection == "all" {
			all++
		}
		if sev, perms := installationRisk(in); sev > severityNone {
			byLevel[sev] = append(byLevel[sev], fmt.Sprintf("%s (%s)", in.AppSlug, strings.Join(perms, ", ")))
			card.RiskyInstalls++
		}
	}
	card.Installations = o.Installations.Value.Total
	const installNote = "Installations in the reviewed organizations, summed. This is not a list of distinct apps and does not include apps owned by the enterprise itself (no API; see Appendix A)"
	b.total(domainIdentity, "GitHub App installations (organization level)", o.Installations.Value.Total, installNote)
	b.total(domainIdentity, "GitHub App installations with access to all repositories (organization level)", all, installNote)
	b.total(domainIdentity, "Suspended GitHub App installations (organization level)", suspended, installNote)

	titles := map[Severity]string{
		severityCritical: "GitHub Apps installed with organization administration permissions",
		severityHigh:     "GitHub Apps with administrative, secrets or workflow write permissions on all repositories",
		severityMedium:   "GitHub Apps with administrative, secrets or workflow write permissions on selected repositories",
	}
	for _, sev := range []Severity{severityCritical, severityHigh, severityMedium} {
		if apps := byLevel[sev]; len(apps) > 0 {
			sort.Strings(apps)
			b.orgIssue("IAM-APP-EXCESSIVE-PERMISSIONS", domainIdentity, sev, titles[sev],
				"Review the app's need for these permissions, reduce them where possible, restrict it to selected repositories and remove apps nobody uses.",
				login, joinLimited(apps, 5))
		}
	}
}

// -----------------------------------------------------------------------------
// Tokens and credentials
// -----------------------------------------------------------------------------

var (
	riskyOrgTokenPermissions = map[string]bool{
		"organization_administration":         true,
		"organization_custom_org_roles":       true,
		"organization_custom_roles":           true,
		"organization_personal_access_tokens": true,
		"organization_secrets":                true,
		"organization_self_hosted_runners":    true,
		"organization_hooks":                  true,
		"members":                             true,
	}
	riskyRepoTokenPermissions = map[string]bool{
		"administration":   true,
		"secrets":          true,
		"workflows":        true,
		"repository_hooks": true,
	}
)

const staleTokenDays = 90

func riskyToken(p patGrant) bool {
	for scope, perms := range p.Permissions {
		for name, level := range perms {
			if !canWrite(level) {
				continue
			}
			if scope == "organization" && riskyOrgTokenPermissions[name] || scope == "repository" && riskyRepoTokenPermissions[name] {
				return true
			}
		}
	}
	return false
}

func olderThan(stamp *string, now time.Time, days int) bool {
	if stamp == nil {
		return true
	}
	t, err := time.Parse(time.RFC3339, *stamp)
	if err != nil {
		return false
	}
	return now.Sub(t) > time.Duration(days)*24*time.Hour
}

func (b *builder) evalPATs(o *orgData, card *OrgScorecard) {
	login := o.Org.Login
	if o.PATRequests.ok() {
		b.total(domainIdentity, "Pending fine-grained PAT requests", o.PATRequests.Value.Total)
	} else {
		b.gap("Fine-grained personal access token requests", login, o.PATRequests.Err)
	}
	if !o.PATs.ok() {
		b.gap("Fine-grained personal access tokens", login, o.PATs.Err)
		return
	}
	grants := o.PATs.Value.Items
	card.FineGrainedPATs = o.PATs.Value.Total
	b.total(domainIdentity, "Fine-grained PATs with access to the organization", o.PATs.Value.Total)

	noExpiry, risky, allRepos, stale := 0, 0, 0, 0
	for _, g := range grants {
		if g.TokenExpiresAt == nil {
			noExpiry++
		}
		if riskyToken(g) {
			risky++
		}
		if g.RepositorySelection == "all" {
			allRepos++
		}
		if olderThan(g.TokenLastUsedAt, b.now, staleTokenDays) && !g.TokenExpired {
			stale++
		}
	}
	rec := "Require approval for fine-grained PATs, cap their lifetime and prefer GitHub Apps for automation."
	if risky > 0 {
		b.orgIssue("IAM-PAT-ADMIN-PERMISSIONS", domainIdentity, severityHigh, "Fine-grained personal access tokens with administrative permissions",
			rec, login, fmt.Sprintf("%d of %d tokens", risky, len(grants)))
	}
	if noExpiry > 0 {
		b.orgIssue("IAM-PAT-NO-EXPIRY", domainIdentity, severityMedium, "Fine-grained personal access tokens without an expiration date",
			rec, login, fmt.Sprintf("%d of %d tokens", noExpiry, len(grants)))
	}
	if allRepos > 0 {
		b.orgIssue("IAM-PAT-ALL-REPOS", domainIdentity, severityLow, "Fine-grained personal access tokens that can access all repositories",
			rec, login, fmt.Sprintf("%d of %d tokens", allRepos, len(grants)))
	}
	if stale > 0 {
		b.orgIssue("IAM-PAT-STALE", domainIdentity, severityLow, fmt.Sprintf("Fine-grained personal access tokens unused for %d days", staleTokenDays),
			"Revoke tokens that have not been used recently.", login, fmt.Sprintf("%d of %d tokens", stale, len(grants)))
	}
	if o.PATs.Value.Truncated {
		b.gap("Fine-grained personal access tokens (more than the first 1000)", login, fmt.Errorf("only %d tokens were listed", len(grants)))
	}
}

func (b *builder) evalCredentialAuthorizations(o *orgData) {
	login := o.Org.Login
	if !o.CredAuth.ok() {
		if httpStatus(o.CredAuth.Err) != 404 {
			b.gap("SSO credential authorizations", login, o.CredAuth.Err)
		}
		return
	}
	classic, ssh, oauth, appTokens, noExpiry := 0, 0, 0, 0, 0
	for _, c := range o.CredAuth.Value.Items {
		kind := strings.ToLower(c.CredentialType)
		switch {
		case strings.Contains(kind, "personal access token"):
			classic++
			if c.AuthorizedCredentialExpireAt == nil {
				noExpiry++
			}
		case strings.Contains(kind, "ssh"):
			ssh++
		case strings.Contains(kind, "oauth"):
			oauth++
		default:
			appTokens++
		}
	}
	const ssoNote = "Only credentials authorized for SAML SSO in the reviewed organizations; this is not a count of all keys or tokens"
	b.total(domainIdentity, "SSO-authorized classic personal access tokens", classic, ssoNote)
	b.total(domainIdentity, "SSO-authorized SSH keys (not all SSH or deploy keys)", ssh, ssoNote+"; deploy keys are repository level and out of scope")
	b.total(domainIdentity, "SSO-authorized OAuth app tokens", oauth, ssoNote)
	b.total(domainIdentity, "SSO-authorized other credentials", appTokens, ssoNote)
	if classic > 0 {
		b.orgIssue("IAM-CLASSIC-PAT", domainIdentity, severityMedium, "Classic personal access tokens are authorized for SAML SSO",
			"Classic tokens cannot be limited to specific repositories; restrict them in the organization's personal access token policy and migrate to fine-grained tokens or GitHub Apps.",
			login, fmt.Sprintf("%d tokens, %d without an expiration", classic, noExpiry))
	}
}

func (b *builder) evalWebhooks(o *orgData, card *OrgScorecard) {
	login := o.Org.Login
	if !o.Webhooks.ok() {
		b.gap("Organization webhooks", login, o.Webhooks.Err)
		return
	}
	card.Webhooks = o.Webhooks.Value.Total
	b.total(domainMonitoring, "Organization webhooks", o.Webhooks.Value.Total)
	var insecure, noSecret []string
	for _, h := range o.Webhooks.Value.Items {
		if !h.Active {
			continue
		}
		target := hookTarget(h.Config.URL)
		if !strings.HasPrefix(strings.ToLower(h.Config.URL), "https://") || strings.TrimSpace(string(h.Config.InsecureSSL)) == "1" {
			insecure = append(insecure, target)
		}
		if h.Config.Secret == "" {
			noSecret = append(noSecret, target)
		}
	}
	if len(insecure) > 0 {
		b.orgIssue("MON-WEBHOOK-INSECURE", domainMonitoring, severityHigh, "Webhooks deliver over HTTP or skip TLS verification",
			"Deliver webhooks only to HTTPS endpoints with SSL verification enabled.", login, joinLimited(insecure, 5))
	}
	if len(noSecret) > 0 {
		b.orgIssue("MON-WEBHOOK-NO-SECRET", domainMonitoring, severityMedium, "Webhooks have no secret configured",
			"Configure a webhook secret and validate the signature on the receiver.", login, joinLimited(noSecret, 5))
	}
}

// hookTarget shows only the host of a webhook URL, never its path or token.
func hookTarget(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "invalid URL"
	}
	return u.Scheme + "://" + u.Host
}

// -----------------------------------------------------------------------------
// Ruleset coverage
// -----------------------------------------------------------------------------

func intResult(r result[totalNodes[json.RawMessage]]) result[int] {
	if !r.ok() {
		return failResult[int](r.Err)
	}
	return okResult(r.Value.TotalCount)
}

func (b *builder) evalRulesetCoverage() {
	for _, o := range b.orgs {
		login := o.Org.Login
		card := b.scorecard(login)
		if !o.Rulesets.ok() {
			continue
		}
		in := coverageInput{
			Org: login, TotalRepos: intResult(o.Repos), ArchivedRepos: intResult(o.Archived),
			Listed: o.RepoListed, Repos: o.RepoList, Props: o.RepoProps,
			Rulesets: o.Rulesets.Value.Nodes, RulesetsComplete: o.Rulesets.Value.TotalCount <= len(o.Rulesets.Value.Nodes),
		}
		cov := computeCoverage(in)
		b.report.Rulesets.Coverage = append(b.report.Rulesets.Coverage, cov)
		card.CoverageKnown = cov.Complete && cov.DefaultBranchUnknown == 0
		card.DefaultBranchPct = cov.ProvenPercent()

		const rec = "Use enterprise or organization rulesets (not only per-repository branch protection) to enforce review and status checks on default branches and tags."
		switch {
		case cov.Evaluated == 0:
		case !cov.confirmedGap():
			b.orgIssue("POL-RULESET-COVERAGE-UNKNOWN", domainPolicy, severityInfo, "Ruleset coverage could not be fully determined",
				"Grant the missing scopes or review the ruleset targeting manually.", login, joinLimited(cov.Notes, 3))
		case cov.DefaultBranchProven == 0:
			b.orgIssue("POL-RULESET-NO-COVERAGE", domainPolicy, severityMedium, "No enforced ruleset provably covers any repository's default branch",
				rec, login, fmt.Sprintf("%d repositories evaluated (archived excluded); repository level branch protection rules are not inspected", cov.Evaluated))
		case cov.ProvenPercent() < 50:
			b.orgIssue("POL-RULESET-LOW-COVERAGE", domainPolicy, severityLow, "Less than half of the repositories have a ruleset that provably covers the default branch",
				rec, login, fmt.Sprintf("%d of %d repositories (%.0f%%)", cov.DefaultBranchProven, cov.Evaluated, cov.ProvenPercent()))
		}
	}
	sort.Slice(b.report.Rulesets.Coverage, func(i, j int) bool {
		return b.report.Rulesets.Coverage[i].Org < b.report.Rulesets.Coverage[j].Org
	})
}
