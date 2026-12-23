package cmd

import (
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

// samlProviderDetail describes the enterprise SAML identity provider, if any.
func samlProviderDetail(e *enterpriseData) string {
	if e.SAML.ok() && e.SAML.Value != nil {
		return "SAML (issuer " + e.SAML.Value.Issuer + ")"
	}
	return ""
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

	b.evalSSO()
	b.evalSCIM()
	b.evalIPAllowList()
	if d.isCloud() {
		b.manual(manualEnterpriseApps, "")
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

func (b *builder) evalSSO() {
	e, d := b.ent, b.d
	if d.isGHES() || d.managedUsers() {
		return
	}
	idp := samlProviderDetail(e)
	entSAML := e.SAML.ok() && e.SAML.Value != nil

	groupErr := firstGroupError(e.SAMLGroups)
	orgSummary := summarizeGroups(e.SAMLGroups)
	switch {
	case entSAML:
		b.row(PolicyRow{
			Domain: domainIdentity, Policy: "SAML single sign-on", Enterprise: "Configured at the enterprise: " + idp,
			Enforced: true, Orgs: orgSummary, Status: "Review",
		})
		b.manual(manualSAMLEnforcement, "An identity provider is configured ("+idp+"), but the API does not show whether SAML is enforced.")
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
		return
	}
	n := e.SCIM.Value.TotalResults
	b.inv(domainIdentity, "SCIM provisioned users", "Enterprise", n, "")
	if n > 0 {
		b.optional("SCIM provisioning", statusEnabled, fmt.Sprintf("%d user(s) provisioned", n))
		return
	}
	b.optional("SCIM provisioning", statusNotConfigured, "No SCIM provisioned users were returned")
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
		b.optional("IP allow list", statusNotEvaluated, describeError(e.IPEnabled.Err))
		return
	}
	enabled := e.IPEnabled.Value == "ENABLED"
	var broad []string
	if e.IPEntries.ok() {
		for _, entry := range e.IPEntries.Value.Nodes {
			if entry.IsActive && broadIPEntry(entry.AllowListValue) {
				broad = append(broad, entry.AllowListValue)
			}
		}
	} else {
		b.gap("IP allow list entries", "", e.IPEntries.Err)
	}

	status := statusEnabled
	var details []string
	if !enabled {
		status = statusNotConfigured
		details = append(details, "The enterprise IP allow list is disabled")
	}
	if e.IPApps.ok() {
		details = append(details, "allow list for installed GitHub Apps: "+strings.ToLower(e.IPApps.Value))
	}
	if e.IPUser.ok() && b.d.managedUsers() {
		details = append(details, "user-level enforcement: "+strings.ToLower(e.IPUser.Value))
	}
	b.optional("IP allow list (enterprise)", status, strings.Join(details, "; "))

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

	b.manual(manualSourceIP, "")
	b.manual(manualAPIRequests, "")
	if d.isCloud() {
		b.manual(manualPackageFirewall, "")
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
	b.evalLicensePolicy()
}

func (b *builder) evalAuditStreams() {
	e, d := b.ent, b.d
	if !e.AuditStreams.ok() {
		b.gap("Audit log streaming", "", e.AuditStreams.Err)
		b.optional("Audit log streaming", statusNotEvaluated, describeError(e.AuditStreams.Err))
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
		b.optional("Audit log streaming", statusNotConfigured, "No stream configured."+manualNote)
		b.add(Finding{
			ID: "MON-AUDIT-STREAM-NONE", Domain: domainMonitoring, Severity: none,
			Title:          "Audit log streaming is not configured",
			Detail:         "Without streaming, audit events (including Git and API request events) are retained only for a limited time in GitHub." + manualNote,
			Recommendation: "Stream the audit log to a SIEM or storage account you control and monitor it for alerts.",
		})
	case healthy == 0:
		b.optional("Audit log streaming", statusNotConfigured, fmt.Sprintf("%d stream(s), all paused or disabled", len(streams)))
		b.add(Finding{
			ID: "MON-AUDIT-STREAM-PAUSED", Domain: domainMonitoring, Severity: severityHigh,
			Title:          "All audit log streams are paused or disabled",
			Detail:         fmt.Sprintf("%d stream(s) exist but none is delivering events.", len(streams)),
			Recommendation: "Resume or re-enable the stream and alert when streaming health changes.",
		})
	case healthy < len(streams):
		b.optional("Audit log streaming", statusPartially, fmt.Sprintf("%d of %d streams active (%s)", healthy, len(streams), strings.Join(typeList, ", ")))
		b.add(Finding{
			ID: "MON-AUDIT-STREAM-PAUSED", Domain: domainMonitoring, Severity: severityMedium,
			Title:          "Some audit log streams are paused or disabled",
			Detail:         fmt.Sprintf("%d of %d streams are not delivering events.", len(streams)-healthy, len(streams)),
			Recommendation: "Resume or remove paused streams.",
		})
	default:
		b.optional("Audit log streaming", statusEnabled, fmt.Sprintf("%d active stream(s): %s", healthy, strings.Join(typeList, ", ")))
	}
}

func keysOf(m map[string]int) map[string]bool {
	set := make(map[string]bool, len(m))
	for k := range m {
		set[k] = true
	}
	return set
}

func (b *builder) evalLicensePolicy() {
	e, d := b.ent, b.d
	if d.isGHES() {
		return
	}
	if !e.LicensePolicy.ok() {
		b.gap("License compliance policy", "", e.LicensePolicy.Err)
		b.optional("License compliance policy", statusNotEvaluated, describeError(e.LicensePolicy.Err))
		return
	}
	p := e.LicensePolicy.Value
	allowed, exceptions := len(p.Licenses.Allowed), len(p.Packages)
	if allowed == 0 && exceptions == 0 {
		b.optional("License compliance policy", statusNotConfigured, "The default license policy has no allowed licenses or package exceptions")
		b.add(Finding{
			ID: "MON-LICENSE-POLICY-EMPTY", Domain: domainMonitoring, Severity: severityLow,
			Title:          "The enterprise license compliance policy is empty",
			Recommendation: "Define the open source licenses your enterprise allows so dependency license violations can be detected.",
		})
		return
	}
	b.optional("License compliance policy", statusEnabled, fmt.Sprintf("%d allowed licenses, %d package exceptions", allowed, exceptions))
}
