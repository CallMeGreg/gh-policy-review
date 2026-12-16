package cmd

import "fmt"

// orgQuery asks the *SettingOrganizations connection of a policy which
// organizations have a given value configured at the organization level.
type orgQuery struct {
	Literal  string   // GraphQL literal passed as value:, e.g. ADMIN or true
	Label    string   // text shown in the report
	Severity Severity // severity when an organization has this value
}

// verdict is the assessment of an enterprise level policy value.
type verdict struct {
	Severity Severity
	Meaning  string
}

// policySpec describes an enterprise policy that can also be set per org.
//
// The enterprise value is read from EnterpriseOwnerInfo. When it is NO_POLICY the
// policy is not enforced for the enterprise, so the organizations that choose a
// concerning value are listed using the matching *SettingOrganizations
// connection (GraphQL), without querying each organization separately.
type policySpec struct {
	ID             string
	Domain         Domain
	Title          string
	Field          string // scalar field on ownerInfo that holds the policy value
	ExtraField     string // optional second field that refines the value
	OrgField       string // *SettingOrganizations connection, empty when none exists
	OrgQueries     []orgQuery
	Enterprise     func(value, extra string) verdict
	Recommendation string
	Applies        func(Deployment) bool
}

const noPolicy = "NO_POLICY"

// enabledIs flags the policy when the enterprise value is ENABLED.
func enabledIs(sev Severity, meaning string) func(string, string) verdict {
	return func(value, _ string) verdict {
		if value == "ENABLED" {
			return verdict{Severity: sev, Meaning: meaning}
		}
		return verdict{}
	}
}

var policySpecs = []policySpec{
	{
		ID:         "base-permission",
		Domain:     domainPolicy,
		Title:      "Base repository permission for members",
		Field:      "defaultRepositoryPermissionSetting",
		OrgField:   "defaultRepositoryPermissionSettingOrganizations",
		OrgQueries: []orgQuery{{"ADMIN", "admin", severityHigh}, {"WRITE", "write", severityMedium}, {"READ", "read", severityNone}, {"NONE", "none", severityNone}},
		Enterprise: func(value, _ string) verdict {
			switch value {
			case "ADMIN":
				return verdict{severityCritical, "every member is an admin of every repository in the enterprise"}
			case "WRITE":
				return verdict{severityHigh, "every member can push to every repository in the enterprise"}
			}
			return verdict{}
		},
		Recommendation: "Set the base permission to Read or No permission and grant write/admin access through teams or custom roles.",
	},
	{
		ID:         "repo-creation",
		Domain:     domainPolicy,
		Title:      "Repository creation by members",
		Field:      "membersCanCreateRepositoriesSetting",
		OrgField:   "membersCanCreateRepositoriesSettingOrganizations",
		OrgQueries: []orgQuery{{"ALL", "any visibility (including public)", severityMedium}, {"PRIVATE", "private only", severityNone}, {"INTERNAL", "internal only", severityNone}, {"DISABLED", "disabled", severityNone}},
		Enterprise: func(value, _ string) verdict {
			switch value {
			case "ALL", "PUBLIC":
				return verdict{severityMedium, "members can create public repositories"}
			}
			return verdict{}
		},
		Recommendation: "Restrict repository creation to private/internal repositories, or to owners, to prevent accidental public exposure.",
	},
	{
		ID:         "private-forking",
		Domain:     domainPolicy,
		Title:      "Forking of private and internal repositories",
		Field:      "allowPrivateRepositoryForkingSetting",
		ExtraField: "allowPrivateRepositoryForkingSettingPolicyValue",
		OrgField:   "allowPrivateRepositoryForkingSettingOrganizations",
		OrgQueries: []orgQuery{{"true", "forking allowed", severityMedium}},
		Enterprise: func(value, extra string) verdict {
			if value != "ENABLED" {
				return verdict{}
			}
			switch extra {
			case "EVERYWHERE":
				return verdict{severityHigh, "private repositories can be forked anywhere, including outside the enterprise"}
			case "USER_ACCOUNTS", "ENTERPRISE_ORGANIZATIONS_USER_ACCOUNTS", "SAME_ORGANIZATION_USER_ACCOUNTS":
				return verdict{severityMedium, "private repositories can be forked to personal accounts (" + extra + ")"}
			}
			return verdict{severityLow, "private repositories can be forked within the enterprise (" + extra + ")"}
		},
		Recommendation: "Disable forking of private and internal repositories, or limit it to organizations within the enterprise.",
	},
	{
		ID:             "visibility-change",
		Domain:         domainPolicy,
		Title:          "Repository visibility changes by admins",
		Field:          "membersCanChangeRepositoryVisibilitySetting",
		OrgField:       "membersCanChangeRepositoryVisibilitySettingOrganizations",
		OrgQueries:     []orgQuery{{"true", "members can change visibility", severityMedium}},
		Enterprise:     enabledIs(severityMedium, "repository admins can make private repositories public"),
		Recommendation: "Allow only organization owners to change repository visibility.",
	},
	{
		ID:             "delete-transfer",
		Domain:         domainPolicy,
		Title:          "Repository deletion and transfer by admins",
		Field:          "membersCanDeleteRepositoriesSetting",
		OrgField:       "membersCanDeleteRepositoriesSettingOrganizations",
		OrgQueries:     []orgQuery{{"true", "members can delete or transfer repositories", severityMedium}},
		Enterprise:     enabledIs(severityMedium, "repository admins can delete or transfer repositories"),
		Recommendation: "Restrict repository deletion and transfer to organization owners.",
	},
	{
		ID:             "delete-issues",
		Domain:         domainPolicy,
		Title:          "Issue deletion by admins",
		Field:          "membersCanDeleteIssuesSetting",
		OrgField:       "membersCanDeleteIssuesSettingOrganizations",
		OrgQueries:     []orgQuery{{"true", "members can delete issues", severityLow}},
		Enterprise:     enabledIs(severityLow, "repository admins can delete issues, removing audit history"),
		Recommendation: "Disable issue deletion so project history is preserved.",
	},
	{
		ID:             "invite-collaborators",
		Domain:         domainIdentity,
		Title:          "Outside collaborator invitations by members",
		Field:          "membersCanInviteCollaboratorsSetting",
		OrgField:       "membersCanInviteCollaboratorsSettingOrganizations",
		OrgQueries:     []orgQuery{{"true", "members can invite outside collaborators", severityMedium}},
		Enterprise:     enabledIs(severityMedium, "repository admins can invite outside collaborators without owner approval"),
		Recommendation: "Limit outside collaborator invitations to organization owners, or require owner approval.",
	},
	{
		ID:             "protected-branch-updates",
		Domain:         domainPolicy,
		Title:          "Repository admins can update protected branches",
		Field:          "membersCanUpdateProtectedBranchesSetting",
		OrgField:       "membersCanUpdateProtectedBranchesSettingOrganizations",
		OrgQueries:     []orgQuery{{"true", "admins can update protected branches", severityMedium}},
		Enterprise:     enabledIs(severityMedium, "repository admins can update protected branches"),
		Recommendation: "Prefer rulesets managed by owners over repository-admin controlled branch protection.",
	},
	{
		ID:             "dependency-insights",
		Domain:         domainPolicy,
		Title:          "Dependency insights visible to members",
		Field:          "membersCanViewDependencyInsightsSetting",
		OrgField:       "membersCanViewDependencyInsightsSettingOrganizations",
		OrgQueries:     []orgQuery{{"true", "members can view dependency insights", severityLow}},
		Enterprise:     enabledIs(severityLow, "members can view organization-wide dependency insights"),
		Recommendation: "Disable dependency insights for members unless every member should see the whole dependency inventory.",
	},
	{
		ID:             "deploy-keys",
		Domain:         domainIdentity,
		Title:          "Deploy keys",
		Field:          "repositoryDeployKeySetting",
		OrgField:       "repositoryDeployKeySettingOrganizations",
		OrgQueries:     []orgQuery{{"true", "deploy keys allowed", severityMedium}},
		Enterprise:     enabledIs(severityMedium, "repositories can use long-lived deploy keys"),
		Recommendation: "Disable deploy keys and use GitHub Apps or short-lived credentials; review existing deploy keys per repository.",
	},
	{
		ID:             "two-factor-required",
		Domain:         domainIdentity,
		Title:          "Two-factor authentication required",
		Field:          "twoFactorRequiredSetting",
		OrgField:       "twoFactorRequiredSettingOrganizations",
		OrgQueries:     []orgQuery{{"false", "2FA not required", severityHigh}},
		Recommendation: "Require two-factor authentication at the enterprise level (or authenticate through an IdP that enforces MFA).",
		Applies:        func(d Deployment) bool { return !d.managedUsers() },
	},
	{
		ID:     "two-factor-methods",
		Domain: domainIdentity,
		Title:  "Insecure two-factor methods (SMS) disallowed",
		Field:  "twoFactorDisallowedMethodsSetting",
		Enterprise: func(value, _ string) verdict {
			if value == noPolicy {
				return verdict{severityLow, "SMS-based two-factor authentication is still permitted"}
			}
			return verdict{}
		},
		Recommendation: "Disallow insecure two-factor methods so members use authenticator apps, security keys or passkeys.",
		Applies:        func(d Deployment) bool { return !d.managedUsers() },
	},
	{
		ID:     "members-can-purchase",
		Domain: domainPolicy,
		Title:  "Members can make purchases",
		Field:  "membersCanMakePurchasesSetting",
		Enterprise: func(value, _ string) verdict {
			if value == "ENABLED" {
				return verdict{severityLow, "organization members can purchase paid features and apps"}
			}
			return verdict{}
		},
		Recommendation: "Disable member purchases so billing stays under enterprise control.",
		Applies:        func(d Deployment) bool { return d.isCloud() },
	},
}

// policyAlias names the aliased fragment for a policy field.
func policyAlias(spec policySpec) string { return "pol_" + sanitizeAlias(spec.ID) }

func policyExtraAlias(spec policySpec) string { return policyAlias(spec) + "_extra" }

func policyOrgAlias(spec policySpec, index int) string {
	return fmt.Sprintf("%s_org%d", policyAlias(spec), index)
}

func sanitizeAlias(id string) string {
	out := []rune(id)
	for i, r := range out {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			out[i] = '_'
		}
	}
	return string(out)
}

// policyFragments returns the ownerInfo fragments needed to evaluate spec.
func policyFragments(spec policySpec, orgSample int) []fragment {
	frags := []fragment{{Alias: policyAlias(spec), Selection: spec.Field}}
	if spec.ExtraField != "" {
		frags = append(frags, fragment{Alias: policyExtraAlias(spec), Selection: spec.ExtraField})
	}
	for i, q := range spec.OrgQueries {
		if spec.OrgField == "" {
			break
		}
		frags = append(frags, fragment{
			Alias:     policyOrgAlias(spec, i),
			Selection: fmt.Sprintf("%s(value: %s, first: %d) { totalCount nodes { login } }", spec.OrgField, q.Literal, orgSample),
		})
	}
	return frags
}
