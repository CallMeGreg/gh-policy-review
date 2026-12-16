package cmd

// checklistEntry is a control that cannot be read through a documented REST or
// GraphQL endpoint, so it is listed for manual review instead.
type checklistEntry struct {
	Item    ChecklistItem
	Applies func(Deployment) bool
}

func anyDeployment(Deployment) bool        { return true }
func cloudOnly(d Deployment) bool          { return d.isCloud() }
func gheCloudNotManaged(d Deployment) bool { return d.isCloud() && !d.managedUsers() }
func managedOnly(d Deployment) bool        { return d.isCloud() && d.managedUsers() }
func gheServerOnly(d Deployment) bool      { return d.isGHES() }

var manualChecklistEntries = []checklistEntry{
	// Identity and access governance
	{ChecklistItem{Domain: domainIdentity, Control: "Require SAML single sign-on (enterprise enforcement)",
		Where:    "Enterprise settings → Authentication security",
		Review:   "SAML SSO is required for all members, the identity provider certificate is current and not close to expiry, and recovery codes are stored safely. The API reports the identity provider, not whether SAML is enforced.",
		AppliesT: "GHEC"}, gheCloudNotManaged},
	{ChecklistItem{Domain: domainIdentity, Control: "SCIM provisioning health and deprovisioning",
		Where:    "Your identity provider's provisioning logs and Enterprise settings → Authentication security",
		Review:   "Provisioning runs without errors, group membership is mapped to teams and roles, and leavers are deprovisioned promptly. The extension only counts provisioned users.",
		AppliesT: "GHEC EMU and data residency"}, managedOnly},
	{ChecklistItem{Domain: domainIdentity, Control: "MFA and conditional access at the identity provider",
		Where:    "Your identity provider",
		Review:   "MFA (preferably phishing-resistant) and conditional access policies apply to the GitHub application. GitHub cannot enforce two-factor authentication for managed users.",
		AppliesT: "GHEC EMU and data residency"}, managedOnly},
	{ChecklistItem{Domain: domainIdentity, Control: "Setup user and break-glass access",
		Where:    "Enterprise settings → Authentication security (recovery codes) and your credential vault",
		Review:   "The setup user's credentials and SSO recovery codes are stored securely, tested, and their use is alerted on.",
		AppliesT: "GHEC EMU and data residency"}, managedOnly},
	{ChecklistItem{Domain: domainIdentity, Control: "Personal access token policies (fine-grained and classic)",
		Where:    "Enterprise settings → Policies → Personal access tokens (and organization settings → Personal access tokens)",
		Review:   "Fine-grained PATs are allowed only where needed and require approval, classic PATs are restricted or disabled, and maximum token lifetime is set. The policy settings have no API; the extension only inventories the tokens that exist per organization.",
		AppliesT: "All"}, anyDeployment},
	{ChecklistItem{Domain: domainIdentity, Control: "OAuth app access restrictions and third-party application policy",
		Where:    "Organization settings → Third-party Access (OAuth app policy)",
		Review:   "OAuth app access restrictions are enabled and only approved applications have organization access.",
		AppliesT: "All"}, anyDeployment},
	{ChecklistItem{Domain: domainIdentity, Control: "Enterprise-owned GitHub Apps and OAuth apps",
		Where:    "Enterprise settings → GitHub Apps / Developer settings",
		Review:   "Apps owned by the enterprise have the minimum permissions, restricted installation targets and rotated keys and secrets. The enterprise apps endpoints require a GitHub App token, so this report cannot list them. The app counts in the inventory are installations in the reviewed organizations (any owner), not enterprise-owned apps.",
		AppliesT: "GHEC"}, cloudOnly},
	{ChecklistItem{Domain: domainIdentity, Control: "Deploy keys and SSH keys",
		Where:    "Repository settings → Deploy keys (repository level) and user settings → SSH keys",
		Review:   "The enterprise and organization policies for deploy keys are evaluated above. Deploy keys themselves are repository level and out of scope, so they are not inventoried here, and the SSH key counts in the report cover only credentials authorized for SAML SSO. Use your own tooling or a separate repository level audit if you need a complete key inventory.",
		AppliesT: "All"}, anyDeployment},
	{ChecklistItem{Domain: domainIdentity, Control: "SSH certificate authorities",
		Where:    "Organization or enterprise settings → Authentication security → SSH certificate authorities",
		Review:   "Only required certificate authorities are registered and certificates are short-lived.",
		AppliesT: "GHEC"}, cloudOnly},
	{ChecklistItem{Domain: domainIdentity, Control: "Authentication method, built-in accounts and site administrators",
		Where:    "Management Console → Authentication and the site admin dashboard",
		Review:   "Authentication uses SAML, LDAP or CAS rather than built-in accounts, two-factor authentication is required, and the list of site administrators and Management Console users is reviewed.",
		AppliesT: "GHES"}, gheServerOnly},

	// Enterprise and organization policies
	{ChecklistItem{Domain: domainPolicy, Control: "Package firewall",
		Where:    "Enterprise settings → Policies",
		Review:   "No REST or GraphQL API is documented for the package firewall. Confirm it is configured to block or quarantine untrusted and unreviewed packages for the registries you use.",
		AppliesT: "GHEC"}, cloudOnly},
	{ChecklistItem{Domain: domainPolicy, Control: "Remaining repository policy options",
		Where:    "Enterprise settings → Policies → Repositories",
		Review:   "Options without an API, such as the default branch name, repository comment visibility, Pages creation and visibility, and project and discussion settings, match your standards or are delegated deliberately.",
		AppliesT: "All"}, anyDeployment},
	{ChecklistItem{Domain: domainPolicy, Control: "Ruleset content (required checks, signed commits, required workflows)",
		Where:    "Enterprise and organization settings → Rulesets",
		Review:   "The extension lists the rule types, targeting and bypass actors; confirm the actual required status checks, review counts and workflow requirements are strong enough.",
		AppliesT: "All"}, anyDeployment},

	// CI/CD and Actions
	{ChecklistItem{Domain: domainCICD, Control: "Enterprise level Actions OIDC issuer and cloud trust policies",
		Where:    "Enterprise settings → Policies → Actions (OpenID Connect) and your cloud provider's trust policies",
		Review:   "A custom issuer, if used, is intended, and cloud trust policies validate the sub, repository and environment claims. The enterprise issuer setting is write-only in the API and trust policies are outside GitHub, so neither can be read. Organization subject claim templates and the custom property inclusions are evaluated through the API.",
		AppliesT: "All"}, anyDeployment},
	{ChecklistItem{Domain: domainCICD, Control: "Runner image, patching and secrets hygiene",
		Where:    "Your runner infrastructure",
		Review:   "Self-hosted runner images are rebuilt and patched on a schedule, runners do not hold long-lived credentials, and runner service accounts have minimal cloud permissions.",
		AppliesT: "All"}, anyDeployment},

	// Runner and network architecture
	{ChecklistItem{Domain: domainNetwork, Control: "Egress filtering and network segmentation for runners",
		Where:    "Your network, firewall, and Azure virtual network configuration",
		Review:   "Runners reach only the endpoints they need, are segmented from production networks, and egress is logged. GitHub-hosted runner traffic that uses a private network is restricted by your network security groups.",
		AppliesT: "All"}, anyDeployment},
	{ChecklistItem{Domain: domainNetwork, Control: "GitHub IP ranges allow-listed in your firewalls",
		Where:    "Your firewall or proxy and the GitHub meta API",
		Review:   "Firewall allow lists for GitHub services are kept in sync with the published ranges (GET /meta).",
		AppliesT: "GHEC"}, cloudOnly},
	{ChecklistItem{Domain: domainNetwork, Control: "Appliance network, TLS and administrative access",
		Where:    "Management Console → Network, Privacy and Settings",
		Review:   "TLS uses a trusted certificate with modern protocols, subdomain isolation is enabled, administrative SSH and the Management Console are restricted to management networks, and the appliance is patched to a supported release.",
		AppliesT: "GHES"}, gheServerOnly},

	// Monitoring and auditability
	{ChecklistItem{Domain: domainMonitoring, Control: "Audit log: include source IP addresses (source IP disclosure)",
		Where:    "Enterprise settings → Settings → Audit log",
		Review:   "Source IP disclosure is enabled so investigations can attribute events. No API exposes this setting, and it cannot be inferred from audit log events.",
		AppliesT: "GHEC"}, cloudOnly},
	{ChecklistItem{Domain: domainMonitoring, Control: "Audit log: API request events",
		Where:    "Enterprise settings → Settings → Audit log",
		Review:   "API request events are enabled and delivered through your audit log stream; they are not shown in the web audit log. No API exposes the setting, and a missing event is not proof that it is disabled.",
		AppliesT: "GHEC"}, cloudOnly},
	{ChecklistItem{Domain: domainMonitoring, Control: "Audit log: Git events",
		Where:    "Enterprise settings → Settings → Audit log",
		Review:   "Git events are enabled for streaming if you need clone, fetch and push attribution. No API exposes the setting.",
		AppliesT: "GHEC"}, cloudOnly},
	{ChecklistItem{Domain: domainMonitoring, Control: "Alerting on high-risk audit events",
		Where:    "Your SIEM or log platform",
		Review:   "Alerts exist for ownership and role changes, SSO and 2FA setting changes, visibility changes, new webhooks and apps, token creation, and audit log stream changes. The stream destination is retained long enough for your compliance needs.",
		AppliesT: "All"}, anyDeployment},
	{ChecklistItem{Domain: domainMonitoring, Control: "Log forwarding, backups and monitoring",
		Where:    "Management Console → Monitoring and the backup utilities",
		Review:   "Audit and system logs are forwarded to an external collector, backups run on schedule and restores are tested, and monitoring alerts on disk, CPU and service health.",
		AppliesT: "GHES"}, gheServerOnly},
}

// manualChecklist returns the controls to review by hand on a deployment.
func manualChecklist(d Deployment) []ChecklistItem {
	var items []ChecklistItem
	for _, entry := range manualChecklistEntries {
		if entry.Applies(d) {
			items = append(items, entry.Item)
		}
	}
	return items
}
