package cmd

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"
)

// collectOptions are the resolved inputs of one review run.
type collectOptions struct {
	Enterprise     string
	Hostname       string
	OrgFilter      []string
	MaxOrgs        int
	EnterpriseOnly bool
	Concurrency    int
	Deployment     Deployment
}

type flexString string

// UnmarshalJSON accepts both "1" and 1, which the webhook API returns for
// insecure_ssl depending on the deployment.
func (f *flexString) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*f = flexString(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*f = flexString(n.String())
	return nil
}

type installation struct {
	ID                  int               `json:"id"`
	AppID               int               `json:"app_id"`
	AppSlug             string            `json:"app_slug"`
	RepositorySelection string            `json:"repository_selection"`
	Permissions         map[string]string `json:"permissions"`
	SuspendedAt         *string           `json:"suspended_at"`
}

type patGrant struct {
	ID    int `json:"id"`
	Owner struct {
		Login string `json:"login"`
	} `json:"owner"`
	RepositorySelection string                       `json:"repository_selection"`
	Permissions         map[string]map[string]string `json:"permissions"`
	TokenExpired        bool                         `json:"token_expired"`
	TokenExpiresAt      *string                      `json:"token_expires_at"`
	TokenLastUsedAt     *string                      `json:"token_last_used_at"`
}

type credentialAuthorization struct {
	Login                        string  `json:"login"`
	CredentialType               string  `json:"credential_type"`
	AuthorizedCredentialExpireAt *string `json:"authorized_credential_expires_at"`
}

type webhook struct {
	ID     int      `json:"id"`
	Name   string   `json:"name"`
	Active bool     `json:"active"`
	Events []string `json:"events"`
	Config struct {
		URL         string     `json:"url"`
		InsecureSSL flexString `json:"insecure_ssl"`
		Secret      string     `json:"secret"`
	} `json:"config"`
}

type orgRoles struct {
	TotalCount int `json:"total_count"`
	Roles      []struct {
		ID          int      `json:"id"`
		Name        string   `json:"name"`
		Source      string   `json:"source"`
		Permissions []string `json:"permissions"`
	} `json:"roles"`
}

type oidcSubTemplate struct {
	IncludeClaimKeys    []string `json:"include_claim_keys"`
	UseImmutableSubject *bool    `json:"use_immutable_subject"`
}

type orgSecret struct {
	Name       string `json:"name"`
	Visibility string `json:"visibility"`
}

type countOnly struct {
	TotalCount int `json:"total_count"`
}

type branchRef struct {
	Name string `json:"name"`
}

type repoRef struct {
	ID               string     `json:"id"`
	DatabaseID       int        `json:"databaseId"`
	Name             string     `json:"name"`
	IsArchived       bool       `json:"isArchived"`
	IsFork           bool       `json:"isFork"`
	Visibility       string     `json:"visibility"`
	DefaultBranchRef *branchRef `json:"defaultBranchRef"`
}

type repoProperties struct {
	RepositoryName string `json:"repository_name"`
	Properties     []struct {
		PropertyName string          `json:"property_name"`
		Value        json.RawMessage `json:"value"`
	} `json:"properties"`
}

// orgData is everything collected for one organization.
type orgData struct {
	Org Organization

	Repos       result[totalNodes[json.RawMessage]]
	Members     result[totalNodes[json.RawMessage]]
	Teams       result[totalNodes[json.RawMessage]]
	IPEnabled   result[string]
	IPEntries   result[totalNodes[ipEntry]]
	IPApps      result[string]
	Notify      result[string]
	SAML        result[*samlProvider]
	Rulesets    result[totalNodes[Ruleset]]
	Outside     result[totalNodes[json.RawMessage]]
	Owners      result[pageList[loginNode]]
	OrgRoles    result[orgRoles]
	SCIM        result[scimList]
	NetworkCfgs result[pageList[networkConfiguration]]

	ActionsPermissions  result[orgActionsPermissions]
	ActionsWorkflow     result[workflowPermissions]
	ActionsSelected     result[selectedActions]
	ActionsForkApproval result[forkApproval]
	ActionsForkPrivate  result[forkPrivateSettings]
	Runners             result[pageList[runner]]
	RunnerGroups        result[pageList[runnerGroup]]
	HostedRunners       result[pageList[hostedRunner]]
	OIDC                result[oidcSubTemplate]
	OIDCProperties      result[[]oidcPropertyInclusion]
	Secrets             result[pageList[orgSecret]]
	Variables           result[countOnly]

	Installations result[pageList[installation]]
	PATs          result[pageList[patGrant]]
	PATRequests   result[pageList[json.RawMessage]]
	CredAuth      result[pageList[credentialAuthorization]]
	Webhooks      result[pageList[webhook]]

	RepoList   result[repoListing]
	RepoProps  result[propListing]
	RepoListed bool
	Archived   result[totalNodes[json.RawMessage]]
}

// orgActionsNeeds records which org level Actions settings still need to be
// read because the enterprise does not already enforce a secure value.
type orgActionsNeeds struct {
	Permissions  bool
	Workflow     bool
	ForkApproval bool
	ForkPrivate  bool
}

var orgFragments = fragmentQuery{
	Template: `query($login: String!) { organization(login: $login) { %s } }`,
	Path:     []string{"organization"},
}

var orgOutsideCollaborators = fragmentQuery{
	Template: `query($slug: String!, $orgs: [String!]) { enterprise(slug: $slug) { ownerInfo { %s } } }`,
	Path:     []string{"enterprise", "ownerInfo"},
}

func orgPath(login, suffix string) string {
	return "orgs/" + url.PathEscape(login) + "/" + suffix
}

// selectOrganizations applies --orgs and --max-orgs to the enterprise's orgs.
func selectOrganizations(all []Organization, opts collectOptions) []Organization {
	selected := all
	if len(opts.OrgFilter) > 0 {
		wanted := map[string]bool{}
		for _, login := range opts.OrgFilter {
			wanted[strings.ToLower(strings.TrimSpace(login))] = true
		}
		selected = nil
		for _, org := range all {
			if wanted[strings.ToLower(org.Login)] {
				selected = append(selected, org)
			}
		}
	}
	if opts.MaxOrgs > 0 && len(selected) > opts.MaxOrgs {
		selected = selected[:opts.MaxOrgs]
	}
	return selected
}

// collectOrganizations reviews organizations concurrently.
func collectOrganizations(c Client, opts collectOptions, ent *enterpriseData, orgs []Organization, tick func(login string)) []*orgData {
	workers := opts.Concurrency
	if workers < 1 {
		workers = 1
	}
	needs := actionsNeeds(ent)
	results := make([]*orgData, len(orgs))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				results[i] = collectOrg(c, opts, needs, orgs[i])
				if tick != nil {
					tick(orgs[i].Login)
				}
			}
		}()
	}
	for i := range orgs {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return results
}

// orgFragmentList are the GraphQL fragments read for every organization.
func orgFragmentList() []fragment {
	return []fragment{
		{"repos", "repositories(first: 1) { totalCount }"},
		{"archived", "repositories(first: 1, isArchived: true) { totalCount }"},
		{"members", "membersWithRole(first: 1) { totalCount }"},
		{"teams", "teams(first: 1) { totalCount }"},
		{"ipEnabled", "ipAllowListEnabledSetting"},
		{"ipEntries", "ipAllowListEntries(first: 100) { totalCount nodes { allowListValue isActive name } }"},
		{"ipApps", "ipAllowListForInstalledAppsEnabledSetting"},
		{"notify", "notificationDeliveryRestrictionEnabledSetting"},
		{"saml", "samlIdentityProvider { ssoUrl issuer digestMethod signatureMethod }"},
		{"rulesets", rulesetSelection(true)},
	}
}

func collectOrg(c Client, opts collectOptions, needs orgActionsNeeds, org Organization) *orgData {
	d := opts.Deployment
	data := &orgData{Org: org}
	login := org.Login

	frags := runFragments(c, orgFragments, map[string]interface{}{"login": login}, orgFragmentList())
	data.Repos = decodeFragment[totalNodes[json.RawMessage]](frags, "repos")
	data.Archived = decodeFragment[totalNodes[json.RawMessage]](frags, "archived")
	data.Members = decodeFragment[totalNodes[json.RawMessage]](frags, "members")
	data.Teams = decodeFragment[totalNodes[json.RawMessage]](frags, "teams")
	data.IPEnabled = decodeFragment[string](frags, "ipEnabled")
	data.IPEntries = decodeFragment[totalNodes[ipEntry]](frags, "ipEntries")
	data.IPApps = decodeFragment[string](frags, "ipApps")
	data.Notify = decodeFragment[string](frags, "notify")
	data.SAML = decodeFragment[*samlProvider](frags, "saml")
	data.Rulesets = decodeFragment[totalNodes[Ruleset]](frags, "rulesets")

	outside := runFragments(c, orgOutsideCollaborators, map[string]interface{}{"slug": opts.Enterprise, "orgs": []string{login}}, []fragment{
		{"outside", "outsideCollaborators(organizationLogins: $orgs, first: 1) { totalCount }"},
	})
	data.Outside = decodeFragment[totalNodes[json.RawMessage]](outside, "outside")

	data.Owners = restPages[loginNode](c, orgPath(login, "members?role=admin"), "", 1000)
	data.OrgRoles = restGet[orgRoles](c, orgPath(login, "organization-roles"))

	if needs.Permissions {
		data.ActionsPermissions = restGet[orgActionsPermissions](c, orgPath(login, "actions/permissions"))
		if data.ActionsPermissions.ok() && data.ActionsPermissions.Value.AllowedActions == "selected" {
			data.ActionsSelected = restGet[selectedActions](c, orgPath(login, "actions/permissions/selected-actions"))
		} else {
			data.ActionsSelected = failResult[selectedActions](errNotApplicable)
		}
	} else {
		data.ActionsPermissions = failResult[orgActionsPermissions](errNotApplicable)
		data.ActionsSelected = failResult[selectedActions](errNotApplicable)
	}
	data.ActionsWorkflow = optionalREST[workflowPermissions](c, needs.Workflow, orgPath(login, "actions/permissions/workflow"))
	data.ActionsForkApproval = optionalREST[forkApproval](c, needs.ForkApproval, orgPath(login, "actions/permissions/fork-pr-contributor-approval"))
	data.ActionsForkPrivate = optionalREST[forkPrivateSettings](c, needs.ForkPrivate, orgPath(login, "actions/permissions/fork-pr-workflows-private-repos"))

	data.Runners = restPages[runner](c, orgPath(login, "actions/runners"), "runners", 2000)
	data.RunnerGroups = restPages[runnerGroup](c, orgPath(login, "actions/runner-groups"), "runner_groups", 500)
	data.OIDC = restGet[oidcSubTemplate](c, orgPath(login, "actions/oidc/customization/sub"))
	data.Secrets = restPages[orgSecret](c, orgPath(login, "actions/secrets"), "secrets", 1000)
	data.Variables = restGet[countOnly](c, orgPath(login, "actions/variables?per_page=1"))
	data.Installations = restPages[installation](c, orgPath(login, "installations"), "installations", 1000)
	data.PATs = restPages[patGrant](c, orgPath(login, "personal-access-tokens"), "", 1000)
	data.PATRequests = restPages[json.RawMessage](c, orgPath(login, "personal-access-token-requests"), "", 1000)
	data.Webhooks = restPages[webhook](c, orgPath(login, "hooks"), "", 200)

	if d.isCloud() {
		data.OIDCProperties = restGet[[]oidcPropertyInclusion](c, orgPath(login, "actions/oidc/customization/properties/repo"))
		data.HostedRunners = restPages[hostedRunner](c, orgPath(login, "actions/hosted-runners"), "runners", 500)
		data.CredAuth = restPages[credentialAuthorization](c, orgPath(login, "credential-authorizations"), "", 2000)
		data.NetworkCfgs = restPages[networkConfiguration](c, orgPath(login, "settings/network-configurations"), "network_configurations", 200)
	} else {
		data.OIDCProperties = failResult[[]oidcPropertyInclusion](errNotApplicable)
		data.HostedRunners = failResult[pageList[hostedRunner]](errNotApplicable)
		data.CredAuth = failResult[pageList[credentialAuthorization]](errNotApplicable)
		data.NetworkCfgs = failResult[pageList[networkConfiguration]](errNotApplicable)
	}
	if d.isCloud() && !d.EMU {
		data.SCIM = restGet[scimList](c, "scim/v2/organizations/"+url.PathEscape(login)+"/Users?startIndex=1&count=1")
	} else {
		data.SCIM = failResult[scimList](errNotApplicable)
	}

	if data.Rulesets.ok() && needsRepositoryList(data.Rulesets.Value.Nodes) {
		data.RepoListed = true
		data.RepoList = listOrganizationRepositories(c, login, repoListLimit)
		if data.RepoList.ok() && needsRepositoryProperties(data.Rulesets.Value.Nodes) {
			data.RepoProps = listRepositoryProperties(c, login)
		}
	}
	return data
}

// optionalREST fetches path only when needed, otherwise reports it as skipped.
func optionalREST[T any](c Client, needed bool, path string) result[T] {
	if !needed {
		return failResult[T](errNotApplicable)
	}
	return restGet[T](c, path)
}

const repoListLimit = 25000

// listOrganizationRepositories pages through an org's repositories (names and
// default branch names only) using GraphQL, stopping after limit repositories.
// Complete is false when the limit cut the listing short.
func listOrganizationRepositories(c Client, login string, limit int) result[repoListing] {
	const query = `query($login: String!, $first: Int!, $endCursor: String) {
		organization(login: $login) {
			repositories(first: $first, after: $endCursor, orderBy: {field: NAME, direction: ASC}) {
				nodes {
					id
					databaseId
					name
					isArchived
					isFork
					visibility
					defaultBranchRef {
						name
					}
				}
				pageInfo {
					hasNextPage
					endCursor
				}
			}
		}
	}`
	var (
		repos     []repoRef
		endCursor *string
	)
	for {
		var response struct {
			Organization *struct {
				Repositories struct {
					Nodes    []repoRef
					PageInfo struct {
						HasNextPage bool
						EndCursor   string
					}
				}
			}
		}
		variables := map[string]interface{}{"login": login, "first": 100, "endCursor": endCursor}
		if err := c.GraphQL(query, variables, &response); err != nil {
			return failResult[repoListing](err)
		}
		if response.Organization == nil {
			return failResult[repoListing](fmt.Errorf("organization %q is not visible to this token", login))
		}
		repos = append(repos, response.Organization.Repositories.Nodes...)
		hasNext := response.Organization.Repositories.PageInfo.HasNextPage
		if !hasNext {
			return okResult(repoListing{Repos: repos, Complete: true})
		}
		if len(repos) >= limit {
			return okResult(repoListing{Repos: repos, Complete: false})
		}
		cursor := response.Organization.Repositories.PageInfo.EndCursor
		endCursor = &cursor
	}
}

// listRepositoryProperties maps repository name to custom property values.
func listRepositoryProperties(c Client, login string) result[propListing] {
	pages := restPages[repoProperties](c, orgPath(login, "properties/values"), "", repoListLimit)
	if !pages.ok() {
		return failResult[propListing](pages.Err)
	}
	out := propListing{ByRepo: map[string]map[string][]string{}, Complete: !pages.Value.Truncated}
	for _, repo := range pages.Value.Items {
		props := map[string][]string{}
		for _, p := range repo.Properties {
			props[p.PropertyName] = propertyValues(p.Value)
		}
		out.ByRepo[strings.ToLower(repo.RepositoryName)] = props
	}
	return okResult(out)
}

// propertyValues normalises a custom property value (string, list or null).
func propertyValues(raw json.RawMessage) []string {
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return []string{single}
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil {
		return many
	}
	return nil
}
