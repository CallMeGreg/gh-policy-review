package cmd

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
)

func loginList(nodes []loginNode) []string {
	logins := make([]string, 0, len(nodes))
	for _, n := range nodes {
		logins = append(logins, n.Login)
	}
	return logins
}

// ownerSeverity rates the number of people holding the owner role.
func ownerSeverity(count int) (Severity, string) {
	switch {
	case count > 10:
		return severityHigh, "More than 10 owners"
	case count > 5:
		return severityMedium, "More than 5 owners"
	case count == 1:
		return severityLow, "Only one owner"
	}
	return severityNone, ""
}

// broadIPEntry reports whether an allow list entry opens a very large range.
func broadIPEntry(value string) bool {
	_, network, err := net.ParseCIDR(strings.TrimSpace(value))
	if err != nil {
		return false
	}
	ones, bits := network.Mask.Size()
	if bits == 32 {
		return ones <= 8
	}
	return ones <= 16
}

func weakSAMLAlgorithm(p *samlProvider) bool {
	return p != nil && (strings.Contains(strings.ToLower(p.DigestMethod), "sha1") || strings.Contains(strings.ToLower(p.SignatureMethod), "sha1"))
}

func identityProviderDetail(e *enterpriseData) string {
	var parts []string
	if e.SAML.ok() && e.SAML.Value != nil {
		parts = append(parts, "SAML (issuer "+e.SAML.Value.Issuer+")")
	}
	if e.OIDC.ok() && e.OIDC.Value != nil {
		parts = append(parts, "OIDC ("+strings.ToLower(e.OIDC.Value.ProviderType)+")")
	}
	return strings.Join(parts, ", ")
}

// -----------------------------------------------------------------------------
// Identity and access governance (enterprise)
// -----------------------------------------------------------------------------

func (b *builder) evalEnterpriseIdentity() {
	e, d := b.ent, b.d

	if e.Owners.ok() {
		n := e.Owners.Value.TotalCount
		logins := loginList(e.Owners.Value.Nodes)
		b.inv(domainIdentity, "Enterprise owners", "Enterprise", n, joinLimited(logins, 15))
		if sev, title := ownerSeverity(n); sev > severityNone {
			detail := fmt.Sprintf("%d people hold the enterprise owner role (%s).", n, joinLimited(logins, 15))
			recommendation := "Limit enterprise owners to the few people who need full control, and use custom roles or organization-level roles for everything else."
			if n == 1 {
				detail = "Only one enterprise owner exists, so a lost or locked account leaves nobody able to administer the enterprise."
				recommendation = "Assign at least two enterprise owners and protect them with phishing-resistant MFA."
			}
			b.add(Finding{ID: "IAM-ENT-OWNERS", Domain: domainIdentity, Severity: sev, Title: title + " in the enterprise", Detail: detail, Recommendation: recommendation})
		}
	} else {
		b.gap("Enterprise owners", "", e.Owners.Err)
	}
	if e.BillingManagers.ok() {
		b.inv(domainIdentity, "Enterprise billing managers", "Enterprise", e.BillingManagers.Value.TotalCount, "")
	} else {
		b.gap("Enterprise billing managers", "", e.BillingManagers.Err)
	}
	if e.MemberCount.ok() {
		b.inv(domainIdentity, "Enterprise members", "Enterprise", e.MemberCount.Value.TotalCount, "")
	} else {
		b.gap("Enterprise member count", "", e.MemberCount.Err)
	}
	if !d.managedUsers() {
		if e.Outside.ok() {
			b.inv(domainIdentity, "Outside collaborators", "Enterprise", e.Outside.Value.TotalCount, "Collaborators who are not members of any enterprise organization")
		} else {
			b.gap("Outside collaborators", "", e.Outside.Err)
		}
	}

	pending := 0
	pendingOK := false
	for _, r := range []result[totalNodes[json.RawMessage]]{e.PendingAdmin, e.PendingMember, e.PendingCollab, e.PendingUnaff} {
		if r.ok() {
			pending += r.Value.TotalCount
			pendingOK = true
		}
	}
	if pendingOK {
		b.inv(domainIdentity, "Pending invitations", "Enterprise", pending, "Administrator, member, collaborator and unaffiliated invitations")
	}
	if e.PendingAdmin.ok() && e.PendingAdmin.Value.TotalCount > 0 {
		b.add(Finding{
			ID: "IAM-PENDING-ADMIN-INVITES", Domain: domainIdentity, Severity: severityLow,
			Title:          "Pending enterprise administrator invitations",
			Detail:         fmt.Sprintf("%d administrator invitation(s) are waiting to be accepted.", e.PendingAdmin.Value.TotalCount),
			Recommendation: "Cancel stale administrator invitations; an unaccepted invitation is a standing path to elevated access.",
		})
	}
	if e.FailedInvites.ok() {
		b.inv(domainIdentity, "Failed invitations", "Enterprise", e.FailedInvites.Value.TotalCount, "")
	}

	b.evalTwoFactorUsers()
	b.evalSSO()
	b.evalSCIM()
	b.evalIPAllowList()
	b.evalDomains()
	if d.isCloud() {
		b.optional("Enterprise-owned GitHub Apps and OAuth apps", "Manual check", "Manual",
			"Not listed: the enterprise apps endpoints need a GitHub App token. App counts in this report are installations in the reviewed organizations, regardless of who owns the app.")
	}

	if e.EnterpriseRoles.ok() {
		custom := 0
		for _, r := range e.EnterpriseRoles.Value.Items {
			if strings.EqualFold(r.Source, "Enterprise") {
				custom++
			}
		}
		b.inv(domainIdentity, "Enterprise roles", "Enterprise", e.EnterpriseRoles.Value.Total, fmt.Sprintf("%d custom", custom))
	} else {
		b.gap("Enterprise roles", "", e.EnterpriseRoles.Err)
	}
}

func (b *builder) evalTwoFactorUsers() {
	e := b.ent
	if b.d.managedUsers() {
		return
	}
	if !e.TFADisabled.ok() {
		b.gap("Users with two-factor authentication disabled", "", e.TFADisabled.Err)
		return
	}
	n := e.TFADisabled.Value.TotalCount
	b.inv(domainIdentity, "Users with two-factor authentication disabled", "Enterprise", n, "")
	if n > 0 {
		b.add(Finding{
			ID: "IAM-2FA-DISABLED-USERS", Domain: domainIdentity, Severity: severityHigh,
			Title:          "Users without two-factor authentication",
			Detail:         fmt.Sprintf("%d user(s) affiliated with the enterprise have two-factor authentication disabled.", n),
			Recommendation: "Require two-factor authentication for the enterprise (or each organization) and remove or remediate these accounts.",
		})
	}
}

func (b *builder) evalSSO() {
	e, d := b.ent, b.d
	idp := identityProviderDetail(e)
	entSAML := e.SAML.ok() && e.SAML.Value != nil

	if d.isGHES() {
		b.row(PolicyRow{Domain: domainIdentity, Policy: "Authentication method and SSO", Enterprise: "Management Console", Status: "Manual check"})
		return
	}
	if e.SAML.ok() && weakSAMLAlgorithm(e.SAML.Value) {
		b.add(Finding{
			ID: "IAM-SAML-WEAK-ALGORITHM", Domain: domainIdentity, Severity: severityMedium,
			Title:          "SAML identity provider uses SHA-1",
			Detail:         fmt.Sprintf("Signature method %q, digest method %q.", e.SAML.Value.SignatureMethod, e.SAML.Value.DigestMethod),
			Recommendation: "Configure the identity provider and GitHub to use SHA-256 or stronger signature and digest methods.",
		})
	}

	if d.managedUsers() {
		status := "OK"
		value := "Configured: " + idp
		if idp == "" {
			switch {
			case !e.SAML.ok() && !e.OIDC.ok():
				status, value = "Not evaluated", "Unknown"
				b.gap("Identity provider (SSO)", "", e.SAML.Err)
			default:
				status, value = "Gap", "No identity provider found"
				b.add(Finding{
					ID: "IAM-EMU-NO-IDP", Domain: domainIdentity, Severity: severityHigh,
					Title:          "No identity provider configuration found for a managed-user enterprise",
					Recommendation: "Configure and enforce single sign-on with your identity provider.",
				})
			}
		}
		b.row(PolicyRow{Domain: domainIdentity, Policy: "Single sign-on through an identity provider", Enterprise: value, Enforced: status == "OK", Status: status})
		return
	}

	groupErr := firstGroupError(e.SAMLGroups)
	orgSummary := summarizeGroups(e.SAMLGroups)
	switch {
	case entSAML:
		b.row(PolicyRow{
			Domain: domainIdentity, Policy: "SAML single sign-on", Enterprise: "Configured at the enterprise: " + idp,
			Enforced: true, Orgs: orgSummary, Status: "Review",
		})
		b.optional("Enterprise SAML enforcement", "Manual check", "Manual", "The API shows that an identity provider is configured but not whether SAML is enforced; confirm in Enterprise settings → Authentication security.")
	case !e.SAML.ok():
		b.gap("Enterprise SAML single sign-on", "", e.SAML.Err)
		b.row(PolicyRow{Domain: domainIdentity, Policy: "SAML single sign-on", Enterprise: "Unknown", Status: "Not evaluated"})
	case groupErr != nil:
		b.gap("SAML single sign-on state of organizations", "", groupErr)
		b.row(PolicyRow{Domain: domainIdentity, Policy: "SAML single sign-on", Enterprise: "Not configured at the enterprise", Status: "Not evaluated"})
	default:
		status := "OK"
		for _, g := range e.SAMLGroups {
			if g.Total > 0 && g.Severity >= severityMedium {
				status = "Gap"
				b.add(Finding{
					ID: "IAM-SAML-ORGS", Domain: domainIdentity, Severity: g.Severity,
					Scope: fmt.Sprintf("%d organization(s)", g.Total), Title: g.Label,
					Detail:         groupDetail(g),
					Recommendation: "Configure SAML single sign-on at the enterprise or organization level and enforce it so only authenticated members can access resources.",
					Orgs:           g.Logins, OrgCount: g.Total,
				})
			}
		}
		b.row(PolicyRow{Domain: domainIdentity, Policy: "SAML single sign-on", Enterprise: "Not configured at the enterprise", Orgs: orgSummary, Status: status})
	}
}

func firstGroupError(groups []orgGroup) error {
	for _, g := range groups {
		if g.Err != nil {
			return g.Err
		}
	}
	return nil
}

func summarizeGroups(groups []orgGroup) string {
	var parts []string
	for _, g := range groups {
		if g.Err == nil {
			parts = append(parts, fmt.Sprintf("%s: %d", g.Label, g.Total))
		}
	}
	return strings.Join(parts, "; ")
}

func groupDetail(g orgGroup) string {
	detail := fmt.Sprintf("%d organization(s): %s", g.Total, joinLimited(g.Logins, 15))
	if g.Total > len(g.Logins) {
		detail += fmt.Sprintf(" (the first %d are listed)", len(g.Logins))
	}
	return detail + "."
}

func (b *builder) evalSCIM() {
	e, d := b.ent, b.d
	if !e.SCIM.ok() {
		if httpStatus(e.SCIM.Err) == 404 && !d.EMU {
			return
		}
		b.gap("SCIM provisioning", "", e.SCIM.Err)
		if d.EMU {
			b.optional("SCIM provisioning", "Manual check", "Manual", "The SCIM API could not be read; confirm provisioning in your identity provider.")
		}
		return
	}
	n := e.SCIM.Value.TotalResults
	b.inv(domainIdentity, "SCIM provisioned users", "Enterprise", n, "")
	if n > 0 {
		b.optional("SCIM provisioning", "Enabled", "API", fmt.Sprintf("%d user(s) provisioned", n))
		return
	}
	b.optional("SCIM provisioning", "Not configured", "API", "No SCIM provisioned users were returned")
	if d.EMU {
		b.add(Finding{
			ID: "IAM-SCIM-NONE", Domain: domainIdentity, Severity: severityMedium,
			Title:          "No SCIM provisioned users in a managed-user enterprise",
			Recommendation: "Provision users and groups through SCIM so access is removed automatically when people leave.",
		})
	}
}

func (b *builder) evalIPAllowList() {
	e := b.ent
	if !e.IPEnabled.ok() {
		b.gap("IP allow list", "", e.IPEnabled.Err)
		b.optional("IP allow list", "Not evaluated", "API", describeError(e.IPEnabled.Err))
		return
	}
	enabled := e.IPEnabled.Value == "ENABLED"
	entries := 0
	active := 0
	var broad []string
	if e.IPEntries.ok() {
		entries = e.IPEntries.Value.TotalCount
		for _, entry := range e.IPEntries.Value.Nodes {
			if entry.IsActive {
				active++
				if broadIPEntry(entry.AllowListValue) {
					broad = append(broad, entry.AllowListValue)
				}
			}
		}
		b.inv(domainIdentity, "IP allow list entries", "Enterprise", entries, fmt.Sprintf("%d active", active))
	} else {
		b.gap("IP allow list entries", "", e.IPEntries.Err)
	}

	status := "Enabled"
	detail := fmt.Sprintf("%d entries (%d active)", entries, active)
	if !enabled {
		status, detail = "Not configured", "The enterprise IP allow list is disabled"
	}
	if e.IPApps.ok() {
		detail += "; allow list for installed GitHub Apps: " + strings.ToLower(e.IPApps.Value)
	}
	if e.IPUser.ok() && b.d.managedUsers() {
		detail += "; user-level enforcement: " + strings.ToLower(e.IPUser.Value)
	}
	b.optional("IP allow list (enterprise)", status, "API", detail)

	policyStatus := "OK"
	if !enabled {
		policyStatus = "Review"
		if !b.orgsReviewed() {
			b.add(Finding{
				ID: "IAM-IP-ALLOWLIST-OFF", Domain: domainIdentity, Severity: severityLow,
				Title:          "IP allow list is not enabled at the enterprise level",
				Detail:         "Organizations may still configure their own allow lists; run without --enterprise-only to check them.",
				Recommendation: "Restrict access to the enterprise to known networks with an IP allow list.",
			})
		}
	}
	if len(broad) > 0 {
		policyStatus = "Gap"
		b.add(Finding{
			ID: "IAM-IP-ALLOWLIST-BROAD", Domain: domainIdentity, Severity: severityHigh,
			Title:          "IP allow list contains very broad ranges",
			Detail:         "Active entries: " + joinLimited(broad, 10),
			Recommendation: "Replace broad ranges with the specific egress addresses of your offices, VPNs and CI systems.",
		})
	}
	b.row(PolicyRow{Domain: domainIdentity, Policy: "IP allow list", Enterprise: status, Enforced: enabled, Status: policyStatus})
}

func (b *builder) evalDomains() {
	e := b.ent
	if e.Domains.ok() {
		verified := 0
		for _, dom := range e.Domains.Value.Nodes {
			if dom.IsVerified {
				verified++
			}
		}
		b.inv(domainIdentity, "Verified domains", "Enterprise", verified, fmt.Sprintf("%d of %d domains verified", verified, e.Domains.Value.TotalCount))
	} else {
		b.gap("Verified domains", "", e.Domains.Err)
	}
	if !e.Notify.ok() {
		b.gap("Email notification restriction", "", e.Notify.Err)
		return
	}
	enabled := e.Notify.Value == "ENABLED"
	status := "Enabled"
	if !enabled {
		status = "Not configured"
		if !b.orgsReviewed() {
			b.add(Finding{
				ID: "POL-NOTIFICATION-RESTRICTION", Domain: domainPolicy, Severity: severityLow,
				Title:          "Email notifications are not restricted to verified domains at the enterprise level",
				Recommendation: "Restrict notification delivery to verified or approved domains so repository content is not mailed to personal addresses.",
			})
		}
	}
	b.optional("Restrict email notifications to verified domains (enterprise)", status, "API", "")
}

// -----------------------------------------------------------------------------
// Enterprise policy matrix
// -----------------------------------------------------------------------------

func humanPolicyValue(value, extra string) string {
	if value == noPolicy {
		return "Not set (organizations choose)"
	}
	text := strings.ToLower(value)
	if extra != "" {
		text += " (" + strings.ToLower(extra) + ")"
	}
	return text
}

func (b *builder) evalPolicies() {
	d := b.d
	byID := map[string]policyData{}
	for _, pd := range b.ent.Policies {
		byID[pd.Spec.ID] = pd
	}
	for _, spec := range policySpecs {
		if spec.Applies != nil && !spec.Applies(d) {
			reason := "Not applicable to this deployment"
			if d.managedUsers() {
				reason = "Not applicable: identities and MFA are managed by the identity provider"
			}
			b.row(PolicyRow{Domain: spec.Domain, Policy: spec.Title, Enterprise: reason, Status: "N/A"})
			continue
		}
		if pd, ok := byID[spec.ID]; ok {
			b.evalPolicy(pd)
		}
	}
}

func (b *builder) evalPolicy(pd policyData) {
	spec := pd.Spec
	if !pd.Value.ok() {
		b.gap(spec.Title, "", pd.Value.Err)
		b.row(PolicyRow{Domain: spec.Domain, Policy: spec.Title, Enterprise: "Unknown", Status: "Not evaluated"})
		return
	}
	value := pd.Value.Value
	extra := ""
	if pd.Extra.ok() {
		extra = pd.Extra.Value
	}
	enforced := value != noPolicy && value != ""
	row := PolicyRow{Domain: spec.Domain, Policy: spec.Title, Enterprise: humanPolicyValue(value, extra), Enforced: enforced, Status: "OK"}

	var v verdict
	if spec.Enterprise != nil {
		v = spec.Enterprise(value, extra)
	}
	if v.Severity > severityNone {
		row.Status = "Gap"
		if v.Severity < severityMedium {
			row.Status = "Review"
		}
		title := spec.Title + " is set permissively at the enterprise level"
		if !enforced {
			title = spec.Title + " is not restricted"
		}
		b.add(Finding{
			ID: "POL-" + strings.ToUpper(spec.ID), Domain: spec.Domain, Severity: v.Severity,
			Title: title, Detail: v.Meaning, Recommendation: spec.Recommendation,
		})
	}

	if !enforced && spec.OrgField != "" {
		b.evalPolicyGroups(pd, &row)
	} else if !enforced && spec.OrgField == "" && v.Severity == severityNone {
		row.Orgs = "No organization level setting"
	}
	b.row(row)
}

// evalPolicyGroups reports the organizations that choose a concerning value for
// a policy the enterprise does not enforce.
func (b *builder) evalPolicyGroups(pd policyData, row *PolicyRow) {
	spec := pd.Spec
	if err := firstGroupError(pd.Groups); err != nil {
		b.gap(spec.Title+" (organization level)", "", err)
		row.Orgs = "Could not evaluate organizations"
		if row.Status == "OK" {
			row.Status = "Not evaluated"
		}
		return
	}
	row.Orgs = summarizeGroups(pd.Groups)
	for _, g := range pd.Groups {
		if g.Total == 0 || g.Severity == severityNone {
			continue
		}
		if g.Severity >= severityMedium {
			row.Status = "Gap"
		} else if row.Status == "OK" {
			row.Status = "Review"
		}
		b.add(Finding{
			ID: "POL-" + strings.ToUpper(spec.ID), Domain: spec.Domain, Severity: g.Severity,
			Scope: fmt.Sprintf("%d organization(s)", g.Total), Title: spec.Title + ": " + g.Label,
			Detail: groupDetail(g), Recommendation: spec.Recommendation + " Enforce the setting at the enterprise level.",
			Orgs: g.Logins, OrgCount: g.Total,
		})
	}
}

// -----------------------------------------------------------------------------
// Enterprise rulesets
// -----------------------------------------------------------------------------

func summarizeRuleset(r Ruleset, level, owner string) RulesetSummary {
	var rules []string
	for _, rule := range r.Rules.Nodes {
		rules = append(rules, rule.Type)
	}
	return RulesetSummary{
		Level: level, Owner: owner, Name: r.Name, Target: r.Target, Enforcement: r.Enforcement,
		Rules: rules, BypassActors: r.BypassActors.TotalCount, Targeting: describeTargeting(r),
	}
}

func (b *builder) evalEnterpriseRulesets() {
	e := b.ent
	if !e.Rulesets.ok() {
		b.gap("Enterprise rulesets", "", e.Rulesets.Err)
		return
	}
	nodes := e.Rulesets.Value.Nodes
	counts := map[string]int{}
	for _, r := range nodes {
		counts[r.Enforcement]++
		b.report.Rulesets.Rulesets = append(b.report.Rulesets.Rulesets, summarizeRuleset(r, sourceEnterprise, b.opts.Enterprise))
		for _, issue := range rulesetBypassIssues(r) {
			b.add(Finding{
				ID: "POL-RULESET-BYPASS", Domain: domainPolicy, Severity: issue.Severity,
				Scope: "Enterprise ruleset " + r.Name, Title: fmt.Sprintf("Enterprise ruleset %q can be bypassed", r.Name),
				Detail:         issue.Detail,
				Recommendation: "Keep ruleset bypass lists short and use \"for pull requests only\" bypass instead of always allowing bypass.",
			})
		}
	}
	b.inv(domainPolicy, "Enterprise rulesets", "Enterprise", e.Rulesets.Value.TotalCount,
		fmt.Sprintf("%d active, %d evaluate, %d disabled", counts["ACTIVE"], counts["EVALUATE"], counts["DISABLED"]))
	if e.Rulesets.Value.TotalCount > len(nodes) {
		b.gap("Enterprise rulesets (more than the first 100)", "", fmt.Errorf("only %d of %d rulesets were returned", len(nodes), e.Rulesets.Value.TotalCount))
	}
	if counts["ACTIVE"] == 0 {
		detail := "No enterprise ruleset is enforcing rules."
		if counts["EVALUATE"] > 0 {
			detail += fmt.Sprintf(" %d ruleset(s) are in evaluate mode and do not block anything.", counts["EVALUATE"])
		}
		b.add(Finding{
			ID: "POL-RULESET-NONE", Domain: domainPolicy, Severity: severityLow,
			Title: "No enterprise rulesets are enforced", Detail: detail,
			Recommendation: "Use enterprise rulesets to enforce a baseline (pull request review, signed commits, tag protection) across organizations.",
		})
	}
}

// -----------------------------------------------------------------------------
// Monitoring and auditability
// -----------------------------------------------------------------------------

func (b *builder) evalEnterpriseMonitoring() {
	e, d := b.ent, b.d
	b.evalAuditStreams()

	b.optional("Audit log: include source IP addresses", "Manual check", "Manual",
		"No REST or GraphQL API exposes this setting. Check Enterprise settings → Audit log → Settings → \"Enable source IP disclosure\".")
	b.optional("Audit log: API request events", "Manual check", "Manual",
		"No API exposes this setting. API request events are only delivered to audit log streams, so their absence in the log is not evidence that the setting is off.")
	if d.isCloud() {
		b.optional("Package firewall", "Manual check", "Manual", "No API is documented for the package firewall; check Enterprise settings → Policies.")
	}

	if d.isCloud() {
		if e.SecurityContact.ok() {
			if strings.TrimSpace(e.SecurityContact.Value) == "" {
				b.add(Finding{
					ID: "MON-SECURITY-CONTACT", Domain: domainMonitoring, Severity: severityLow,
					Title:          "No enterprise security contact is set",
					Recommendation: "Set a security contact email so GitHub can reach your security team about incidents.",
				})
			}
		} else {
			b.gap("Enterprise security contact", "", e.SecurityContact.Err)
		}
	}
	b.evalLicenses()
}

func (b *builder) evalAuditStreams() {
	e, d := b.ent, b.d
	if !e.AuditStreams.ok() {
		b.gap("Audit log streaming", "", e.AuditStreams.Err)
		b.optional("Audit log streaming", "Not evaluated", "API", describeError(e.AuditStreams.Err))
		return
	}
	streams := e.AuditStreams.Value
	types := map[string]int{}
	healthy := 0
	for _, s := range streams {
		types[s.StreamType]++
		if s.Enabled && s.PausedAt == nil {
			healthy++
		}
	}
	var typeList []string
	for _, t := range sortedKeys(keysOf(types)) {
		typeList = append(typeList, fmt.Sprintf("%s ×%d", t, types[t]))
	}
	b.inv(domainMonitoring, "Audit log streams", "Enterprise", len(streams), strings.Join(typeList, ", "))

	manualNote := ""
	none := severityHigh
	if d.isGHES() {
		none = severityMedium
		manualNote = " Log forwarding configured in the Management Console is not visible through the API."
	}
	switch {
	case len(streams) == 0:
		b.optional("Audit log streaming", "Not configured", "API", "No stream configured."+manualNote)
		b.add(Finding{
			ID: "MON-AUDIT-STREAM-NONE", Domain: domainMonitoring, Severity: none,
			Title:          "Audit log streaming is not configured",
			Detail:         "Without streaming, audit events (including Git and API request events) are retained only for a limited time in GitHub." + manualNote,
			Recommendation: "Stream the audit log to a SIEM or storage account you control and monitor it for alerts.",
		})
	case healthy == 0:
		b.optional("Audit log streaming", "Not configured", "API", fmt.Sprintf("%d stream(s), all paused or disabled", len(streams)))
		b.add(Finding{
			ID: "MON-AUDIT-STREAM-PAUSED", Domain: domainMonitoring, Severity: severityHigh,
			Title:          "All audit log streams are paused or disabled",
			Detail:         fmt.Sprintf("%d stream(s) exist but none is delivering events.", len(streams)),
			Recommendation: "Resume or re-enable the stream and alert when streaming health changes.",
		})
	case healthy < len(streams):
		b.optional("Audit log streaming", "Partially", "API", fmt.Sprintf("%d of %d streams active (%s)", healthy, len(streams), strings.Join(typeList, ", ")))
		b.add(Finding{
			ID: "MON-AUDIT-STREAM-PAUSED", Domain: domainMonitoring, Severity: severityMedium,
			Title:          "Some audit log streams are paused or disabled",
			Detail:         fmt.Sprintf("%d of %d streams are not delivering events.", len(streams)-healthy, len(streams)),
			Recommendation: "Resume or remove paused streams.",
		})
	default:
		b.optional("Audit log streaming", "Enabled", "API", fmt.Sprintf("%d active stream(s): %s", healthy, strings.Join(typeList, ", ")))
	}
}

func keysOf(m map[string]int) map[string]bool {
	set := make(map[string]bool, len(m))
	for k := range m {
		set[k] = true
	}
	return set
}

func (b *builder) evalLicenses() {
	e, d := b.ent, b.d
	if e.Licenses.ok() {
		l := e.Licenses.Value
		b.inv(domainMonitoring, "Licensed seats consumed", "Enterprise", l.TotalSeatsConsumed, fmt.Sprintf("of %d purchased", l.TotalSeatsPurchased))
		switch {
		case l.TotalSeatsPurchased > 0 && l.TotalSeatsConsumed > l.TotalSeatsPurchased:
			b.add(Finding{
				ID: "MON-LICENSE-OVERAGE", Domain: domainMonitoring, Severity: severityMedium,
				Title:          "More seats are consumed than purchased",
				Detail:         fmt.Sprintf("%d consumed, %d purchased.", l.TotalSeatsConsumed, l.TotalSeatsPurchased),
				Recommendation: "Review consumed licenses, remove unused accounts or purchase additional seats.",
			})
		case l.TotalSeatsPurchased > 0 && percent(l.TotalSeatsConsumed, l.TotalSeatsPurchased) >= 90:
			b.add(Finding{
				ID: "MON-LICENSE-NEAR-LIMIT", Domain: domainMonitoring, Severity: severityLow,
				Title:  "Seat usage is close to the purchased limit",
				Detail: fmt.Sprintf("%d of %d seats consumed.", l.TotalSeatsConsumed, l.TotalSeatsPurchased),
			})
		}
	} else {
		b.gap("License seat usage", "", e.Licenses.Err)
	}
	if e.GHESLicense.ok() {
		l := e.GHESLicense.Value
		b.inv(domainMonitoring, "Licensed seats used", "Enterprise", l.SeatsUsed, "GHES "+l.Kind+" license")
		switch {
		case l.DaysUntilExpiration < 0:
			b.add(Finding{ID: "MON-GHES-LICENSE-EXPIRED", Domain: domainMonitoring, Severity: severityCritical, Title: "The GitHub Enterprise Server license has expired", Detail: "Expired " + l.ExpireAt + "."})
		case l.DaysUntilExpiration < 30:
			b.add(Finding{ID: "MON-GHES-LICENSE-EXPIRING", Domain: domainMonitoring, Severity: severityHigh, Title: "The GitHub Enterprise Server license expires soon", Detail: fmt.Sprintf("%d days left (%s).", l.DaysUntilExpiration, l.ExpireAt)})
		case l.DaysUntilExpiration < 90:
			b.add(Finding{ID: "MON-GHES-LICENSE-EXPIRING", Domain: domainMonitoring, Severity: severityMedium, Title: "The GitHub Enterprise Server license expires within 90 days", Detail: fmt.Sprintf("%d days left (%s).", l.DaysUntilExpiration, l.ExpireAt)})
		}
	} else {
		b.gap("GitHub Enterprise Server license", "", e.GHESLicense.Err)
	}

	if d.isGHES() {
		return
	}
	if !e.LicensePolicy.ok() {
		b.gap("License compliance policy", "", e.LicensePolicy.Err)
		b.optional("License compliance policy", "Not evaluated", "API", describeError(e.LicensePolicy.Err))
		return
	}
	p := e.LicensePolicy.Value
	allowed, exceptions := len(p.Licenses.Allowed), len(p.Packages)
	b.inv(domainMonitoring, "License compliance policy: allowed licenses", "Enterprise", allowed, fmt.Sprintf("%d package exceptions", exceptions))
	if allowed == 0 && exceptions == 0 {
		b.optional("License compliance policy", "Not configured", "API", "The default license policy has no allowed licenses or package exceptions")
		b.add(Finding{
			ID: "MON-LICENSE-POLICY-EMPTY", Domain: domainMonitoring, Severity: severityLow,
			Title:          "The enterprise license compliance policy is empty",
			Recommendation: "Define the open source licenses your enterprise allows so dependency license violations can be detected.",
		})
		return
	}
	b.optional("License compliance policy", "Enabled", "API", fmt.Sprintf("%d allowed licenses, %d package exceptions", allowed, exceptions))
}
