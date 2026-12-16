package cmd

import (
	"net/url"
	"strings"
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

// metaURL is the public GET /meta endpoint, which lists GitHub's IP ranges.
func (l siteLinks) metaURL() string {
	switch {
	case l.Host == "github.com":
		return "https://api.github.com/meta"
	case strings.HasSuffix(l.Host, ".ghe.com"):
		return "https://api." + l.Host + "/meta"
	}
	return "https://" + l.Host + "/api/v3/meta"
}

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
	metaAPI            = linkSpec{Type: linkAPI}
	outsideGitHub      = linkSpec{Type: linkExternal}
)

func (s linkSpec) resolve(l siteLinks) string {
	switch s.Type {
	case linkSettings:
		return l.settingsURL(s.Path)
	case linkOverview:
		return l.enterpriseURL()
	case linkConsole:
		return l.consoleURL()
	case linkAPI:
		return l.metaURL()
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
func managedOnly(d Deployment) bool        { return d.isCloud() && d.managedUsers() }
func gheServerOnly(d Deployment) bool      { return d.isGHES() }

// Manual check IDs that evaluators raise in the "Requires manual review" section.
const (
	manualSAMLEnforcement = "saml-enforcement"
	manualSCIMHealth      = "scim-health"
	manualEnterpriseApps  = "enterprise-apps"
	manualPackageFirewall = "package-firewall"
	manualOIDCIssuer      = "oidc-issuer"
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
	{ManualCheck{ID: manualSCIMHealth, Domain: domainIdentity, Control: "SCIM provisioning health and deprovisioning",
		Reason:    "The API returns provisioned users only, not provisioning errors or identity provider mappings.",
		Where:     "Enterprise settings → Authentication security, and your identity provider's provisioning logs",
		Review:    "Provisioning runs without errors, group membership is mapped to teams and roles, and leavers are deprovisioned promptly.",
		AppliesTo: "GHEC EMU and data residency"}, settingsPage("security"), managedOnly},
	{ManualCheck{ID: "idp-mfa", Domain: domainIdentity, Control: "MFA and conditional access at the identity provider",
		Reason:    "These are configured in your identity provider, outside GitHub. GitHub cannot enforce two-factor authentication for managed users.",
		Where:     "Your identity provider (outside GitHub)",
		Review:    "MFA (preferably phishing-resistant) and conditional access policies apply to the GitHub application.",
		AppliesTo: "GHEC EMU and data residency"}, outsideGitHub, managedOnly},
	{ManualCheck{ID: "setup-user", Domain: domainIdentity, Control: "Setup user and break-glass access",
		Reason:    "No API shows how the setup user's credentials and recovery codes are handled.",
		Where:     "Enterprise settings → Authentication security (recovery codes), and your credential vault",
		Review:    "The setup user's credentials and SSO recovery codes are stored securely, tested, and their use is alerted on.",
		AppliesTo: "GHEC EMU and data residency"}, settingsPage("security"), managedOnly},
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
	{ManualCheck{ID: "ssh-cas", Domain: domainIdentity, Control: "SSH certificate authorities",
		Reason:    "This review does not read SSH certificate authorities or certificate lifetimes.",
		Where:     "Enterprise settings → Authentication security → SSH certificate authorities (organizations can add their own)",
		Review:    "Only required certificate authorities are registered and certificates are short-lived.",
		AppliesTo: "GHEC"}, settingsPage("security"), cloudOnly},
	{ManualCheck{ID: "ghes-authentication", Domain: domainIdentity, Control: "Authentication method, built-in accounts and site administrators",
		Reason:    "These are Management Console and site admin settings, outside this review's API access.",
		Where:     "Management Console → Authentication, and the site admin dashboard",
		Review:    "Authentication uses SAML, LDAP or CAS rather than built-in accounts, two-factor authentication is required, and the list of site administrators and Management Console users is reviewed.",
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
		Review:    "Options such as the default branch name, repository comment visibility, Pages creation and visibility, and project and discussion settings match your standards or are delegated deliberately.",
		AppliesTo: "All"}, enterpriseOverview, anyDeployment},
	{ManualCheck{ID: "ruleset-content", Domain: domainPolicy, Control: "Ruleset content (required checks, signed commits, required workflows)",
		Reason:    "The report lists rule types, targeting and bypass actors, but cannot judge whether the rule parameters are strong enough.",
		Where:     "Enterprise settings → Policies → Rulesets, and each organization's Settings → Rules",
		Review:    "The required status checks, review counts and workflow requirements in each ruleset are strong enough.",
		AppliesTo: "All"}, enterpriseOverview, anyDeployment},

	// CI/CD and Actions
	{ManualCheck{ID: manualOIDCIssuer, Domain: domainCICD, Control: "Enterprise level Actions OIDC issuer and cloud trust policies",
		Reason:    "The enterprise issuer setting is write-only in the API and trust policies live in your cloud provider, so neither can be read. Organization subject claim templates and custom property inclusions are evaluated through the API.",
		Where:     "Enterprise settings → Policies → Actions → OIDC configuration; trust policies are confirmed with your cloud provider",
		Review:    "A custom issuer, if used, is intended, and cloud trust policies validate the sub, repository and environment claims. Cloud trust must be confirmed with each cloud provider, outside GitHub.",
		AppliesTo: "All"}, settingsPage("actions/oidc-configuration"), anyDeployment},
	{ManualCheck{ID: "runner-hygiene", Domain: domainCICD, Control: "Runner image, patching and secrets hygiene",
		Reason:    "Runner images and credentials live in your infrastructure, outside GitHub.",
		Where:     "Your runner infrastructure (outside GitHub)",
		Review:    "Self-hosted runner images are rebuilt and patched on a schedule, runners do not hold long-lived credentials, and runner service accounts have minimal cloud permissions.",
		AppliesTo: "All"}, outsideGitHub, anyDeployment},

	// Runner and network architecture
	{ManualCheck{ID: "runner-egress", Domain: domainNetwork, Control: "Egress filtering and network segmentation for runners",
		Reason:    "Network controls live in your infrastructure, outside GitHub.",
		Where:     "Your network, firewall and Azure virtual network configuration (outside GitHub)",
		Review:    "Runners reach only the endpoints they need, are segmented from production networks, and egress is logged. Traffic from GitHub-hosted runners on a private network is restricted by your network security groups.",
		AppliesTo: "All"}, outsideGitHub, anyDeployment},
	{ManualCheck{ID: "github-ip-ranges", Domain: domainNetwork, Control: "GitHub IP ranges allow-listed in your firewalls",
		Reason:    "Your firewall configuration is outside GitHub; the published ranges come from the meta API.",
		Where:     "Your firewall or proxy, compared with the GitHub meta API (GET /meta)",
		Review:    "Firewall allow lists for GitHub services are kept in sync with the published ranges.",
		AppliesTo: "GHEC"}, metaAPI, cloudOnly},
	{ManualCheck{ID: "ghes-appliance", Domain: domainNetwork, Control: "Appliance network, TLS and administrative access",
		Reason:    "Appliance settings are in the Management Console, outside this review's API access.",
		Where:     "Management Console → Network, Privacy and Settings",
		Review:    "TLS uses a trusted certificate with modern protocols, subdomain isolation is enabled, administrative SSH and the Management Console are restricted to management networks, and the appliance is patched to a supported release.",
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
	{ManualCheck{ID: "audit-alerting", Domain: domainMonitoring, Control: "Alerting on high-risk audit events",
		Reason:    "Alerting is configured in your SIEM or log platform, outside GitHub.",
		Where:     "Your SIEM or log platform (outside GitHub)",
		Review:    "Alerts exist for ownership and role changes, SSO and 2FA setting changes, visibility changes, new webhooks and apps, token creation, and audit log stream changes. The stream destination is retained long enough for your compliance needs.",
		AppliesTo: "All"}, outsideGitHub, anyDeployment},
	{ManualCheck{ID: "ghes-log-forwarding", Domain: domainMonitoring, Control: "Log forwarding, backups and monitoring",
		Reason:    "These are configured in the Management Console and your backup host, outside this review's API access.",
		Where:     "Management Console → Monitoring, and the backup utilities",
		Review:    "Audit and system logs are forwarded to an external collector, backups run on schedule and restores are tested, and monitoring alerts on disk, CPU and service health.",
		AppliesTo: "GHES"}, managementConsole, gheServerOnly},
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
