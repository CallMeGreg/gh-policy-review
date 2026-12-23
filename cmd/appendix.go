package cmd

import (
	"net/url"
)

// siteLinks builds web links for one enterprise on one host.
type siteLinks struct {
	Host       string
	Enterprise string
}

func (l siteLinks) enterpriseURL() string {
	return "https://" + l.Host + "/enterprises/" + url.PathEscape(l.Enterprise)
}

// settingsURL is a page under the enterprise settings, e.g. "security".
func (l siteLinks) settingsURL(path string) string {
	return l.enterpriseURL() + "/settings/" + path
}

func (l siteLinks) consoleURL() string { return "https://" + l.Host + "/setup" }

// linkSpec says where a manual check is confirmed. Only verified routes are
// used as settings links; other GitHub pages link to the enterprise overview
// and describe the navigation in Where.
type linkSpec struct {
	Type string
	Path string // settings path, for linkSettings
}

func settingsPage(path string) linkSpec { return linkSpec{Type: linkSettings, Path: path} }

var (
	enterpriseOverview = linkSpec{Type: linkOverview}
	managementConsole  = linkSpec{Type: linkConsole}
)

func (s linkSpec) resolve(l siteLinks) string {
	switch s.Type {
	case linkSettings:
		return l.settingsURL(s.Path)
	case linkOverview:
		return l.enterpriseURL()
	case linkConsole:
		return l.consoleURL()
	}
	return ""
}

// checklistEntry is a control that cannot be read through a documented REST or
// GraphQL endpoint, so it is listed for manual review instead. Item.Reason is
// the default explanation of why; Item.Review is what to confirm.
type checklistEntry struct {
	Item    ManualCheck
	Link    linkSpec
	Applies func(Deployment) bool
}

func (e checklistEntry) resolve(l siteLinks) ManualCheck {
	item := e.Item
	item.LinkType = e.Link.Type
	item.URL = e.Link.resolve(l)
	return item
}

func anyDeployment(Deployment) bool        { return true }
func cloudOnly(d Deployment) bool          { return d.isCloud() }
func gheCloudNotManaged(d Deployment) bool { return d.isCloud() && !d.managedUsers() }
func gheServerOnly(d Deployment) bool      { return d.isGHES() }

// Manual check IDs that evaluators raise in the "Requires manual review" section.
const (
	manualSAMLEnforcement = "saml-enforcement"
	manualEnterpriseApps  = "enterprise-apps"
	manualPackageFirewall = "package-firewall"
	manualSourceIP        = "audit-source-ip"
	manualAPIRequests     = "audit-api-requests"
)

var manualChecklistEntries = []checklistEntry{
	// Identity and access governance
	{ManualCheck{ID: manualSAMLEnforcement, Domain: domainIdentity, Control: "Require SAML single sign-on (enterprise enforcement)",
		Reason:    "The API reports the identity provider, not whether SAML is enforced.",
		Where:     "Enterprise settings → Authentication security",
		Review:    "SAML SSO is required for all members, the identity provider certificate is current and not close to expiry, and recovery codes are stored safely.",
		AppliesTo: "GHEC"}, settingsPage("security"), gheCloudNotManaged},
	{ManualCheck{ID: "pat-policies", Domain: domainIdentity, Control: "Personal access token policies (fine-grained and classic)",
		Reason:    "The token policy settings have no API; the report only inventories the tokens that exist per organization.",
		Where:     "Enterprise settings → Policies → Personal access tokens (and each organization's Settings → Personal access tokens)",
		Review:    "Fine-grained PATs are allowed only where needed and require approval, classic PATs are restricted or disabled, and a maximum token lifetime is set.",
		AppliesTo: "All"}, enterpriseOverview, anyDeployment},
	{ManualCheck{ID: "oauth-restrictions", Domain: domainIdentity, Control: "OAuth app access restrictions and third-party application policy",
		Reason:    "No API exposes the OAuth application policy.",
		Where:     "Each organization: Settings → Third-party Access → OAuth application policy",
		Review:    "OAuth app access restrictions are enabled and only approved applications have organization access.",
		AppliesTo: "All"}, enterpriseOverview, anyDeployment},
	{ManualCheck{ID: manualEnterpriseApps, Domain: domainIdentity, Control: "Enterprise-owned GitHub Apps and OAuth apps",
		Reason:    "The enterprise apps endpoints need a GitHub App token, so this report cannot list them. App counts in the inventory are installations in the reviewed organizations (any owner), not enterprise-owned apps.",
		Where:     "Enterprise settings → GitHub Apps",
		Review:    "Apps owned by the enterprise have the minimum permissions, restricted installation targets, and rotated keys and secrets.",
		AppliesTo: "GHEC"}, settingsPage("apps"), cloudOnly},
	{ManualCheck{ID: "deploy-ssh-keys", Domain: domainIdentity, Control: "Deploy keys and SSH keys",
		Reason:    "Deploy keys are repository level and out of scope, so they are not inventoried, and the SSH key counts in the report cover only credentials authorized for SAML SSO.",
		Where:     "Enterprise settings → Policies → Repositories (deploy key policy); the keys themselves are in repository and user settings",
		Review:    "The enterprise and organization deploy key policies are evaluated in this report. Use your own tooling or a separate repository level audit if you need a complete key inventory.",
		AppliesTo: "All"}, enterpriseOverview, anyDeployment},
	{ManualCheck{ID: "ghes-authentication", Domain: domainIdentity, Control: "Built-in accounts and site administrators",
		Reason:    "These are Management Console and site admin settings, outside this review's API access.",
		Where:     "Management Console → Authentication, and the site admin dashboard",
		Review:    "Built-in accounts are limited to the ones you need and require two-factor authentication, and the list of site administrators and Management Console users is reviewed.",
		AppliesTo: "GHES"}, managementConsole, gheServerOnly},

	// Enterprise and organization policies
	{ManualCheck{ID: manualPackageFirewall, Domain: domainPolicy, Control: "Package firewall",
		Reason:    "No REST or GraphQL API is documented for the package firewall.",
		Where:     "Enterprise settings → Policies → Package firewall",
		Review:    "The package firewall is configured to block or quarantine untrusted and unreviewed packages for the registries you use.",
		AppliesTo: "GHEC"}, settingsPage("policies/package_firewall"), cloudOnly},
	{ManualCheck{ID: "repository-policy-options", Domain: domainPolicy, Control: "Remaining repository policy options",
		Reason:    "These options have no API.",
		Where:     "Enterprise settings → Policies → Repositories",
		Review:    "Options such as Pages creation and visibility, and project and discussion settings match your standards or are delegated deliberately.",
		AppliesTo: "All"}, enterpriseOverview, anyDeployment},

	// Runner and network architecture
	{ManualCheck{ID: "ghes-appliance", Domain: domainNetwork, Control: "Appliance network and administrative access",
		Reason:    "Appliance settings are in the Management Console, outside this review's API access.",
		Where:     "Management Console → Network, Privacy and Settings",
		Review:    "Subdomain isolation is enabled, and administrative SSH and the Management Console are restricted to management networks.",
		AppliesTo: "GHES"}, managementConsole, gheServerOnly},

	// Monitoring and auditability
	{ManualCheck{ID: manualSourceIP, Domain: domainMonitoring, Control: "Audit log: include source IP addresses (source IP disclosure)",
		Reason:    "No REST or GraphQL API exposes this setting, and it cannot be inferred from audit log events.",
		Where:     "Enterprise settings → Audit log → Settings (event settings)",
		Review:    "Source IP disclosure is enabled so investigations can attribute events.",
		AppliesTo: "All"}, settingsPage("audit-log/event_settings"), anyDeployment},
	{ManualCheck{ID: manualAPIRequests, Domain: domainMonitoring, Control: "Audit log: API request events",
		Reason:    "No API exposes this setting. API request events are only delivered to audit log streams, so their absence in the log is not evidence that the setting is off.",
		Where:     "Enterprise settings → Audit log → Settings (event settings)",
		Review:    "API request events are enabled and delivered through your audit log stream; they are not shown in the web audit log.",
		AppliesTo: "All"}, settingsPage("audit-log/event_settings"), anyDeployment},
	{ManualCheck{ID: "audit-git-events", Domain: domainMonitoring, Control: "Audit log: Git events",
		Reason:    "No API exposes this setting.",
		Where:     "Enterprise settings → Audit log",
		Review:    "Git events are available to your audit log stream if you need clone, fetch and push attribution.",
		AppliesTo: "GHEC"}, enterpriseOverview, cloudOnly},
}

func checklistEntryByID(id string) (checklistEntry, bool) {
	for _, entry := range manualChecklistEntries {
		if entry.Item.ID == id {
			return entry, true
		}
	}
	return checklistEntry{}, false
}

// manualChecklist returns the controls to review by hand on a deployment,
// leaving out those already listed under "Requires manual review".
func manualChecklist(d Deployment, l siteLinks, listed map[string]bool) []ManualCheck {
	var items []ManualCheck
	for _, entry := range manualChecklistEntries {
		if entry.Applies(d) && !listed[entry.Item.ID] {
			items = append(items, entry.resolve(l))
		}
	}
	return items
}
