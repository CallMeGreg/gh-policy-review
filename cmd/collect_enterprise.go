package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
)

// errNotApplicable marks a check that does not exist on this deployment type.
// It is skipped silently instead of being reported as a gap.
var errNotApplicable = errors.New("not applicable to this deployment")

// -----------------------------------------------------------------------------
// Shared response shapes
// -----------------------------------------------------------------------------

type totalNodes[T any] struct {
	TotalCount int `json:"totalCount"`
	Nodes      []T `json:"nodes"`
}

type loginNode struct {
	Login string `json:"login"`
}

type samlProvider struct {
	SsoURL          string `json:"ssoUrl"`
	Issuer          string `json:"issuer"`
	DigestMethod    string `json:"digestMethod"`
	SignatureMethod string `json:"signatureMethod"`
}

type oidcProvider struct {
	ProviderType string `json:"providerType"`
	TenantID     string `json:"tenantId"`
}

type ipEntry struct {
	AllowListValue string `json:"allowListValue"`
	IsActive       bool   `json:"isActive"`
	Name           string `json:"name"`
}

type domainNode struct {
	Domain     string `json:"domain"`
	IsVerified bool   `json:"isVerified"`
	IsApproved bool   `json:"isApproved"`
}

type enterpriseActionsPermissions struct {
	EnabledOrganizations string `json:"enabled_organizations"`
	AllowedActions       string `json:"allowed_actions"`
	ShaPinningRequired   bool   `json:"sha_pinning_required"`
}

type orgActionsPermissions struct {
	EnabledRepositories string `json:"enabled_repositories"`
	AllowedActions      string `json:"allowed_actions"`
	ShaPinningRequired  bool   `json:"sha_pinning_required"`
}

type workflowPermissions struct {
	DefaultWorkflowPermissions   string `json:"default_workflow_permissions"`
	CanApprovePullRequestReviews bool   `json:"can_approve_pull_request_reviews"`
}

type forkApproval struct {
	ApprovalPolicy string `json:"approval_policy"`
}

type forkPrivateSettings struct {
	RunWorkflowsFromForkPullRequests  bool `json:"run_workflows_from_fork_pull_requests"`
	SendWriteTokensToWorkflows        bool `json:"send_write_tokens_to_workflows"`
	SendSecretsAndVariables           bool `json:"send_secrets_and_variables"`
	RequireApprovalForForkPRWorkflows bool `json:"require_approval_for_fork_pr_workflows"`
}

type selectedActions struct {
	GithubOwnedAllowed bool     `json:"github_owned_allowed"`
	VerifiedAllowed    bool     `json:"verified_allowed"`
	PatternsAllowed    []string `json:"patterns_allowed"`
}

type retentionSettings struct {
	Days               int `json:"days"`
	MaximumAllowedDays int `json:"maximum_allowed_days"`
}

type selfHostedPermissions struct {
	DisableForAllOrgs bool `json:"disable_self_hosted_runners_for_all_orgs"`
}

type runnerGroup struct {
	ID                       int      `json:"id"`
	Name                     string   `json:"name"`
	Visibility               string   `json:"visibility"`
	Default                  bool     `json:"default"`
	AllowsPublicRepositories bool     `json:"allows_public_repositories"`
	RestrictedToWorkflows    bool     `json:"restricted_to_workflows"`
	SelectedWorkflows        []string `json:"selected_workflows"`
	NetworkConfigurationID   string   `json:"network_configuration_id"`
	Inherited                bool     `json:"inherited"`
}

type runnerLabel struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type runner struct {
	ID            int           `json:"id"`
	RunnerGroupID int           `json:"runner_group_id"`
	Name          string        `json:"name"`
	OS            string        `json:"os"`
	Status        string        `json:"status"`
	Busy          bool          `json:"busy"`
	Ephemeral     *bool         `json:"ephemeral"`
	Labels        []runnerLabel `json:"labels"`
}

type hostedRunner struct {
	ID              int    `json:"id"`
	Name            string `json:"name"`
	Status          string `json:"status"`
	Platform        string `json:"platform"`
	PublicIPEnabled bool   `json:"public_ip_enabled"`
}

type networkConfiguration struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	ComputeService string `json:"compute_service"`
}

type auditStream struct {
	ID            int     `json:"id"`
	StreamType    string  `json:"stream_type"`
	StreamDetails string  `json:"stream_details"`
	Enabled       bool    `json:"enabled"`
	PausedAt      *string `json:"paused_at"`
}

type consumedLicenses struct {
	TotalSeatsConsumed  int `json:"total_seats_consumed"`
	TotalSeatsPurchased int `json:"total_seats_purchased"`
}

type licensePolicy struct {
	Licenses struct {
		Allowed []struct {
			SpdxID string `json:"spdx_id"`
		} `json:"allowed"`
	} `json:"licenses"`
	Packages []struct {
		PackageManager string `json:"package_manager"`
		Name           string `json:"name"`
		Action         string `json:"action"`
	} `json:"packages"`
}

type enterpriseRole struct {
	ID     int    `json:"id"`
	Name   string `json:"name"`
	Source string `json:"source"`
}

type oidcPropertyInclusion struct {
	CustomPropertyName string `json:"custom_property_name"`
	InclusionSource    string `json:"inclusion_source"`
}

type scimList struct {
	TotalResults int `json:"totalResults"`
}

type ghesLicense struct {
	SeatsUsed           int    `json:"seats_used"`
	Kind                string `json:"kind"`
	DaysUntilExpiration int    `json:"days_until_expiration"`
	ExpireAt            string `json:"expire_at"`
}

type metaInfo struct {
	InstalledVersion string `json:"installed_version"`
}

// -----------------------------------------------------------------------------
// Rulesets (GraphQL)
// -----------------------------------------------------------------------------

type propertyTarget struct {
	Name           string   `json:"name"`
	PropertyValues []string `json:"propertyValues"`
}

type bypassActor struct {
	BypassMode        string `json:"bypassMode"`
	OrganizationAdmin bool   `json:"organizationAdmin"`
	EnterpriseOwner   bool   `json:"enterpriseOwner"`
	EnterpriseRole    bool   `json:"enterpriseRole"`
	RepositoryRole    string `json:"repositoryRoleName"`
	DeployKey         bool   `json:"deployKey"`
	Actor             *struct {
		TypeName string `json:"__typename"`
		Name     string `json:"name"`
		Slug     string `json:"slug"`
	} `json:"actor"`
}

// Ruleset is a repository ruleset as returned by the GraphQL API.
type Ruleset struct {
	DatabaseID  int    `json:"databaseId"`
	Name        string `json:"name"`
	Target      string `json:"target"`
	Enforcement string `json:"enforcement"`
	Source      struct {
		TypeName      string `json:"__typename"`
		Slug          string `json:"slug"`
		Login         string `json:"login"`
		NameWithOwner string `json:"nameWithOwner"`
	} `json:"source"`
	Conditions struct {
		RefName *struct {
			Include []string `json:"include"`
			Exclude []string `json:"exclude"`
		} `json:"refName"`
		RepositoryName *struct {
			Include   []string `json:"include"`
			Exclude   []string `json:"exclude"`
			Protected bool     `json:"protected"`
		} `json:"repositoryName"`
		RepositoryID *struct {
			RepositoryIDs []string `json:"repositoryIds"`
		} `json:"repositoryId"`
		RepositoryProperty *struct {
			Include []propertyTarget `json:"include"`
			Exclude []propertyTarget `json:"exclude"`
		} `json:"repositoryProperty"`
		OrganizationProperty *struct {
			Include []propertyTarget `json:"include"`
			Exclude []propertyTarget `json:"exclude"`
		} `json:"organizationProperty"`
	} `json:"conditions"`
	Rules struct {
		Nodes []struct {
			Type string `json:"type"`
		} `json:"nodes"`
	} `json:"rules"`
	BypassActors totalNodes[bypassActor] `json:"bypassActors"`
}

// rulesetSelection is the GraphQL selection shared by enterprise and org rulesets.
func rulesetSelection(includeParents bool) string {
	parents := ""
	if includeParents {
		parents = ", includeParents: true"
	}
	return fmt.Sprintf(`rulesets(first: 100%s) {
		totalCount
		nodes {
			databaseId name target enforcement
			source { __typename ... on Enterprise { slug } ... on Organization { login } ... on Repository { nameWithOwner } }
			conditions {
				refName { include exclude }
				repositoryName { include exclude protected }
				repositoryId { repositoryIds }
				repositoryProperty { include { name propertyValues } exclude { name propertyValues } }
				organizationProperty { include { name propertyValues } exclude { name propertyValues } }
			}
			rules(first: 100) { nodes { type } }
			bypassActors(first: 50) { totalCount nodes { bypassMode organizationAdmin enterpriseOwner enterpriseRole repositoryRoleName deployKey actor { __typename ... on Team { name } ... on App { slug } } } }
		}
	}`, parents)
}

// -----------------------------------------------------------------------------
// Enterprise data
// -----------------------------------------------------------------------------

type orgGroup struct {
	Label    string
	Severity Severity
	Total    int
	Logins   []string
	Err      error
}

type policyData struct {
	Spec   policySpec
	Value  result[string]
	Extra  result[string]
	Groups []orgGroup
}

type enterpriseData struct {
	Slug          string
	Name          string
	URL           string
	ViewerIsAdmin bool
	OrgCount      int

	Owners          result[totalNodes[loginNode]]
	BillingManagers result[totalNodes[loginNode]]
	MemberCount     result[totalNodes[json.RawMessage]]
	SAML            result[*samlProvider]
	OIDC            result[*oidcProvider]
	TFADisabled     result[totalNodes[loginNode]]
	Outside         result[totalNodes[json.RawMessage]]
	PendingAdmin    result[totalNodes[json.RawMessage]]
	PendingMember   result[totalNodes[json.RawMessage]]
	PendingCollab   result[totalNodes[json.RawMessage]]
	PendingUnaff    result[totalNodes[json.RawMessage]]
	FailedInvites   result[totalNodes[json.RawMessage]]
	Domains         result[totalNodes[domainNode]]
	Notify          result[string]
	SecurityContact result[string]

	IPEnabled result[string]
	IPEntries result[totalNodes[ipEntry]]
	IPApps    result[string]
	IPUser    result[string]

	Policies []policyData
	// SAMLGroups lists organizations by SAML SSO state (unconfigured,
	// configured, enforced) and is empty when the query was not run.
	SAMLGroups []orgGroup
	Rulesets   result[totalNodes[Ruleset]]

	ActionsPermissions  result[enterpriseActionsPermissions]
	ActionsWorkflow     result[workflowPermissions]
	ActionsSelected     result[selectedActions]
	ActionsForkApproval result[forkApproval]
	ActionsForkPrivate  result[forkPrivateSettings]
	ActionsRetention    result[retentionSettings]
	ActionsSelfHosted   result[selfHostedPermissions]

	RunnerGroups   result[pageList[runnerGroup]]
	Runners        result[pageList[runner]]
	HostedRunners  result[pageList[hostedRunner]]
	NetworkConfigs result[pageList[networkConfiguration]]

	AuditStreams    result[[]auditStream]
	Licenses        result[consumedLicenses]
	LicensePolicy   result[licensePolicy]
	EnterpriseRoles result[pageList[enterpriseRole]]
	OIDCProperties  result[[]oidcPropertyInclusion]
	SCIM            result[scimList]
	GHESLicense     result[ghesLicense]
}

// enterpriseTopTemplate and enterpriseOwnerTemplate splice fragments into the
// enterprise query.
var (
	enterpriseTop = fragmentQuery{
		Template: `query($slug: String!) { enterprise(slug: $slug) { %s } }`,
		Path:     []string{"enterprise"},
	}
	enterpriseOwner = fragmentQuery{
		Template: `query($slug: String!) { enterprise(slug: $slug) { ownerInfo { %s } } }`,
		Path:     []string{"enterprise", "ownerInfo"},
	}
)

// enterpriseTopFragments are the fragments on the Enterprise object itself.
func enterpriseTopFragments() []fragment {
	return []fragment{
		{"securityContact", "securityContactEmail"},
		{"members", "members(first: 1) { totalCount }"},
		{"rulesets", rulesetSelection(false)},
	}
}

// enterpriseOwnerFragments are the fragments on ownerInfo for a deployment,
// together with the policies they evaluate.
func enterpriseOwnerFragments(d Deployment) ([]fragment, []policySpec) {
	frags := []fragment{
		{"owners", "admins(role: OWNER, first: 100) { totalCount nodes { login } }"},
		{"billingManagers", "admins(role: BILLING_MANAGER, first: 1) { totalCount }"},
		{"saml", "samlIdentityProvider { ssoUrl issuer digestMethod signatureMethod }"},
		{"oidc", "oidcProvider { providerType tenantId }"},
		{"tfaDisabled", "affiliatedUsersWithTwoFactorDisabled(first: 1) { totalCount }"},
		{"outside", "outsideCollaborators(first: 1) { totalCount }"},
		{"pendingAdmin", "pendingAdminInvitations(first: 1) { totalCount }"},
		{"pendingMember", "pendingMemberInvitations(first: 1) { totalCount }"},
		{"pendingCollab", "pendingCollaboratorInvitations(first: 1) { totalCount }"},
		{"pendingUnaff", "pendingUnaffiliatedMemberInvitations(first: 1) { totalCount }"},
		{"failedInvites", "failedInvitations(first: 1) { totalCount }"},
		{"domains", "domains(first: 100) { totalCount nodes { domain isVerified isApproved } }"},
		{"notify", "notificationDeliveryRestrictionEnabledSetting"},
		{"ipEnabled", "ipAllowListEnabledSetting"},
		{"ipEntries", "ipAllowListEntries(first: 100) { totalCount nodes { allowListValue isActive name } }"},
		{"ipApps", "ipAllowListForInstalledAppsEnabledSetting"},
		{"ipUser", "ipAllowListUserLevelEnforcementEnabledSetting"},
	}
	if !(d.EMUKnown && d.EMU) {
		for i, state := range samlStates {
			frags = append(frags, fragment{
				Alias:     fmt.Sprintf("saml_orgs%d", i),
				Selection: fmt.Sprintf("samlIdentityProviderSettingOrganizations(value: %s, first: %d) { totalCount nodes { login } }", state.Literal, orgSampleSize),
			})
		}
	}
	var applicable []policySpec
	for _, spec := range policySpecs {
		if spec.Applies == nil || spec.Applies(d) {
			applicable = append(applicable, spec)
			frags = append(frags, policyFragments(spec, orgSampleSize)...)
		}
	}
	return frags, applicable
}

// collectEnterprise gathers enterprise level settings. The enterprise lookup
// itself is the only fatal step; everything else records its own failure.
func collectEnterprise(c Client, opts collectOptions) (*enterpriseData, error) {
	data := &enterpriseData{Slug: opts.Enterprise}

	var head struct {
		Enterprise *struct {
			Name          string `json:"name"`
			URL           string `json:"url"`
			ViewerIsAdmin bool   `json:"viewerIsAdmin"`
			Organizations struct {
				TotalCount int `json:"totalCount"`
			} `json:"organizations"`
		} `json:"enterprise"`
	}
	const headQuery = `query($slug: String!) {
		enterprise(slug: $slug) {
			name
			url
			viewerIsAdmin
			organizations(first: 1) { totalCount }
		}
	}`
	if err := c.GraphQL(headQuery, map[string]interface{}{"slug": opts.Enterprise}, &head); err != nil {
		return nil, fmt.Errorf("looking up enterprise %q (the token needs the read:enterprise scope and the enterprise owner role): %w", opts.Enterprise, err)
	}
	if head.Enterprise == nil {
		return nil, fmt.Errorf("enterprise %q was not found on %s, or it is not visible to this token", opts.Enterprise, opts.Hostname)
	}
	data.Name = head.Enterprise.Name
	data.URL = head.Enterprise.URL
	data.ViewerIsAdmin = head.Enterprise.ViewerIsAdmin
	data.OrgCount = head.Enterprise.Organizations.TotalCount

	variables := map[string]interface{}{"slug": opts.Enterprise}
	d := opts.Deployment

	top := runFragments(c, enterpriseTop, variables, enterpriseTopFragments())
	data.SecurityContact = decodeFragment[string](top, "securityContact")
	data.MemberCount = decodeFragment[totalNodes[json.RawMessage]](top, "members")
	data.Rulesets = decodeFragment[totalNodes[Ruleset]](top, "rulesets")

	frags, applicable := enterpriseOwnerFragments(d)
	owner := runFragments(c, enterpriseOwner, variables, frags)

	data.Owners = decodeFragment[totalNodes[loginNode]](owner, "owners")
	data.BillingManagers = decodeFragment[totalNodes[loginNode]](owner, "billingManagers")
	data.SAML = decodeFragment[*samlProvider](owner, "saml")
	data.OIDC = decodeFragment[*oidcProvider](owner, "oidc")
	data.TFADisabled = decodeFragment[totalNodes[loginNode]](owner, "tfaDisabled")
	data.Outside = decodeFragment[totalNodes[json.RawMessage]](owner, "outside")
	data.PendingAdmin = decodeFragment[totalNodes[json.RawMessage]](owner, "pendingAdmin")
	data.PendingMember = decodeFragment[totalNodes[json.RawMessage]](owner, "pendingMember")
	data.PendingCollab = decodeFragment[totalNodes[json.RawMessage]](owner, "pendingCollab")
	data.PendingUnaff = decodeFragment[totalNodes[json.RawMessage]](owner, "pendingUnaff")
	data.FailedInvites = decodeFragment[totalNodes[json.RawMessage]](owner, "failedInvites")
	data.Domains = decodeFragment[totalNodes[domainNode]](owner, "domains")
	data.Notify = decodeFragment[string](owner, "notify")
	data.IPEnabled = decodeFragment[string](owner, "ipEnabled")
	data.IPEntries = decodeFragment[totalNodes[ipEntry]](owner, "ipEntries")
	data.IPApps = decodeFragment[string](owner, "ipApps")
	data.IPUser = decodeFragment[string](owner, "ipUser")

	if !(d.EMUKnown && d.EMU) {
		for i, state := range samlStates {
			data.SAMLGroups = append(data.SAMLGroups, decodeOrgGroup(owner, fmt.Sprintf("saml_orgs%d", i), state.Label, state.Severity))
		}
	}

	for _, spec := range applicable {
		pd := policyData{Spec: spec, Value: decodeFragment[string](owner, policyAlias(spec))}
		if spec.ExtraField != "" {
			pd.Extra = decodeFragment[string](owner, policyExtraAlias(spec))
		}
		if spec.OrgField != "" {
			for i, q := range spec.OrgQueries {
				pd.Groups = append(pd.Groups, decodeOrgGroup(owner, policyOrgAlias(spec, i), q.Label, q.Severity))
			}
		}
		data.Policies = append(data.Policies, pd)
	}

	collectEnterpriseREST(c, opts, data)
	return data, nil
}

// orgSampleSize is how many organizations are listed per setting value; the
// totals are always exact.
const orgSampleSize = 100

// samlStates are the SAML SSO states an organization can be in.
var samlStates = []orgQuery{
	{"UNCONFIGURED", "SAML SSO not configured", severityHigh},
	{"CONFIGURED", "SAML SSO configured but not enforced", severityMedium},
	{"ENFORCED", "SAML SSO enforced", severityNone},
}

func decodeOrgGroup(results fragmentResults, alias, label string, severity Severity) orgGroup {
	conn := decodeFragment[totalNodes[loginNode]](results, alias)
	group := orgGroup{Label: label, Severity: severity, Err: conn.Err, Total: conn.Value.TotalCount}
	for _, n := range conn.Value.Nodes {
		group.Logins = append(group.Logins, n.Login)
	}
	return group
}

func enterprisePath(slug, suffix string) string {
	return "enterprises/" + url.PathEscape(slug) + "/" + suffix
}

// collectEnterpriseREST fills in the data only the REST API exposes.
func collectEnterpriseREST(c Client, opts collectOptions, data *enterpriseData) {
	slug := opts.Enterprise
	d := opts.Deployment

	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	run := func(fn func()) {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			fn()
		}()
	}

	run(func() {
		data.ActionsPermissions = restGet[enterpriseActionsPermissions](c, enterprisePath(slug, "actions/permissions"))
	})
	run(func() {
		data.ActionsWorkflow = restGet[workflowPermissions](c, enterprisePath(slug, "actions/permissions/workflow"))
	})
	run(func() {
		data.ActionsForkApproval = restGet[forkApproval](c, enterprisePath(slug, "actions/permissions/fork-pr-contributor-approval"))
	})
	run(func() {
		data.ActionsForkPrivate = restGet[forkPrivateSettings](c, enterprisePath(slug, "actions/permissions/fork-pr-workflows-private-repos"))
	})
	run(func() {
		data.ActionsRetention = restGet[retentionSettings](c, enterprisePath(slug, "actions/permissions/artifact-and-log-retention"))
	})
	run(func() {
		data.ActionsSelfHosted = restGet[selfHostedPermissions](c, enterprisePath(slug, "actions/permissions/self-hosted-runners"))
	})
	run(func() {
		data.RunnerGroups = restPages[runnerGroup](c, enterprisePath(slug, "actions/runner-groups"), "runner_groups", 1000)
	})
	run(func() {
		data.Runners = restPages[runner](c, enterprisePath(slug, "actions/runners"), "runners", 5000)
	})
	run(func() {
		data.AuditStreams = restGet[[]auditStream](c, enterprisePath(slug, "audit-log/streams"))
	})

	if !d.isCloud() {
		data.HostedRunners = failResult[pageList[hostedRunner]](errNotApplicable)
		data.NetworkConfigs = failResult[pageList[networkConfiguration]](errNotApplicable)
		data.Licenses = failResult[consumedLicenses](errNotApplicable)
		data.LicensePolicy = failResult[licensePolicy](errNotApplicable)
		data.EnterpriseRoles = failResult[pageList[enterpriseRole]](errNotApplicable)
		data.OIDCProperties = failResult[[]oidcPropertyInclusion](errNotApplicable)
	} else {
		run(func() {
			data.OIDCProperties = restGet[[]oidcPropertyInclusion](c, enterprisePath(slug, "actions/oidc/customization/properties/repo"))
		})
		run(func() {
			data.HostedRunners = restPages[hostedRunner](c, enterprisePath(slug, "actions/hosted-runners"), "runners", 1000)
		})
		run(func() {
			data.NetworkConfigs = restPages[networkConfiguration](c, enterprisePath(slug, "network-configurations"), "network_configurations", 500)
		})
		run(func() {
			data.Licenses = restGet[consumedLicenses](c, enterprisePath(slug, "consumed-licenses?per_page=1"))
		})
		run(func() {
			data.LicensePolicy = restGet[licensePolicy](c, enterprisePath(slug, "license-compliance/policies/default"))
		})
		run(func() {
			data.EnterpriseRoles = restPages[enterpriseRole](c, enterprisePath(slug, "enterprise-roles"), "roles", 500)
		})
	}

	if d.isGHES() {
		run(func() { data.GHESLicense = restGet[ghesLicense](c, "enterprise/settings/license") })
	} else {
		data.GHESLicense = failResult[ghesLicense](errNotApplicable)
	}

	if d.isCloud() && (d.EMU || !d.EMUKnown) {
		run(func() {
			data.SCIM = restGet[scimList](c, "scim/v2/enterprises/"+url.PathEscape(slug)+"/Users?startIndex=1&count=1")
		})
	} else {
		data.SCIM = failResult[scimList](errNotApplicable)
	}
	wg.Wait()

	// The allowed-actions list only exists when the policy is "selected".
	if data.ActionsPermissions.ok() && data.ActionsPermissions.Value.AllowedActions == "selected" {
		data.ActionsSelected = restGet[selectedActions](c, enterprisePath(slug, "actions/permissions/selected-actions"))
	} else if data.ActionsPermissions.ok() {
		data.ActionsSelected = failResult[selectedActions](errNotApplicable)
	} else {
		data.ActionsSelected = failResult[selectedActions](data.ActionsPermissions.Err)
	}
}

// sortedKeys returns the keys of a set in alphabetical order.
func sortedKeys(set map[string]bool) []string {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// joinLimited joins up to limit items and reports how many were left out.
func joinLimited(items []string, limit int) string {
	if len(items) <= limit {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:limit], ", "), len(items)-limit)
}
