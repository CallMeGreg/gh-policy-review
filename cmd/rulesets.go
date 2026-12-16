package cmd

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// tri is a three-valued answer. "Unknown" is never counted as a confirmed gap.
type tri int

const (
	triNo tri = iota
	triYes
	triUnknown
)

func and3(a, b tri) tri {
	if a == triNo || b == triNo {
		return triNo
	}
	if a == triUnknown || b == triUnknown {
		return triUnknown
	}
	return triYes
}

func or3(a, b tri) tri {
	if a == triYes || b == triYes {
		return triYes
	}
	if a == triUnknown || b == triUnknown {
		return triUnknown
	}
	return triNo
}

func fromBool(v bool) tri {
	if v {
		return triYes
	}
	return triNo
}

// Ruleset targets and sources as reported by the GraphQL API.
const (
	targetBranch     = "BRANCH"
	targetTag        = "TAG"
	targetPush       = "PUSH"
	targetRepository = "REPOSITORY"

	sourceEnterprise   = "Enterprise"
	sourceOrganization = "Organization"
)

var coverageTargets = []string{targetBranch, targetTag, targetPush, targetRepository}

// isActive reports whether the ruleset is enforcing (not disabled or evaluate).
func (r Ruleset) isActive() bool { return r.Enforcement == "ACTIVE" }

// sourceLevel maps the GraphQL source type to Enterprise or Organization.
func (r Ruleset) sourceLevel() string {
	switch r.Source.TypeName {
	case "Enterprise":
		return sourceEnterprise
	case "Organization":
		return sourceOrganization
	}
	return ""
}

// -----------------------------------------------------------------------------
// Pattern matching
// -----------------------------------------------------------------------------

var (
	globMu    sync.Mutex
	globCache = map[string]*regexp.Regexp{}
)

// globToRegexp converts a ruleset fnmatch-style pattern: ** crosses slashes,
// * and ? do not.
func globToRegexp(pattern string) *regexp.Regexp {
	globMu.Lock()
	defer globMu.Unlock()
	if re, ok := globCache[pattern]; ok {
		return re
	}
	var sb strings.Builder
	sb.WriteString("(?i)^")
	for i := 0; i < len(pattern); i++ {
		switch ch := pattern[i]; ch {
		case '*':
			if i+1 < len(pattern) && pattern[i+1] == '*' {
				sb.WriteString(".*")
				i++
			} else {
				sb.WriteString("[^/]*")
			}
		case '?':
			sb.WriteString("[^/]")
		default:
			sb.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	sb.WriteString("$")
	re := regexp.MustCompile(sb.String())
	globCache[pattern] = re
	return re
}

// matchesPattern reports whether name matches one of the include/exclude
// patterns that rulesets use (globs plus the ~ALL keyword).
func matchesPattern(patterns []string, name string) bool {
	for _, pattern := range patterns {
		if pattern == "~ALL" || globToRegexp(pattern).MatchString(name) {
			return true
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// Which repositories does a ruleset target?
// -----------------------------------------------------------------------------

func (r Ruleset) hasNameCondition() bool {
	return r.Conditions.RepositoryName != nil && len(r.Conditions.RepositoryName.Include) > 0
}

func (r Ruleset) hasIDCondition() bool {
	return r.Conditions.RepositoryID != nil && len(r.Conditions.RepositoryID.RepositoryIDs) > 0
}

func (r Ruleset) hasPropertyCondition() bool {
	p := r.Conditions.RepositoryProperty
	return p != nil && (len(p.Include) > 0 || len(p.Exclude) > 0)
}

// targetsAllRepositories reports whether the ruleset provably applies to every
// repository without looking at any repository.
func targetsAllRepositories(r Ruleset) bool {
	if r.hasIDCondition() || r.hasPropertyCondition() || !r.hasNameCondition() {
		return false
	}
	n := r.Conditions.RepositoryName
	if len(n.Exclude) > 0 {
		return false
	}
	for _, pattern := range n.Include {
		if pattern == "~ALL" {
			return true
		}
	}
	return false
}

// repoTargeted reports whether a ruleset's repository conditions match repo.
// Conditions that are not recognised, or that depend on data which was not
// fully available, give triUnknown instead of a guess.
func repoTargeted(r Ruleset, repo repoRef, props map[string][]string, propsComplete bool) tri {
	if !r.hasNameCondition() && !r.hasIDCondition() && !r.hasPropertyCondition() {
		return triUnknown
	}
	if n := r.Conditions.RepositoryName; n != nil {
		if r.hasNameCondition() && !matchesPattern(n.Include, repo.Name) {
			return triNo
		}
		if matchesPattern(n.Exclude, repo.Name) {
			return triNo
		}
	}
	if r.hasIDCondition() {
		found := false
		for _, id := range r.Conditions.RepositoryID.RepositoryIDs {
			if id == repo.ID || id == strconv.Itoa(repo.DatabaseID) {
				found = true
			}
		}
		if !found {
			return triNo
		}
	}
	if r.hasPropertyCondition() {
		if !propsComplete {
			return triUnknown
		}
		for _, want := range r.Conditions.RepositoryProperty.Include {
			if !propertyMatches(props, want) {
				return triNo
			}
		}
		for _, banned := range r.Conditions.RepositoryProperty.Exclude {
			if propertyMatches(props, banned) {
				return triNo
			}
		}
	}
	return triYes
}

func propertyMatches(props map[string][]string, want propertyTarget) bool {
	for name, values := range props {
		if !strings.EqualFold(name, want.Name) {
			continue
		}
		for _, have := range values {
			for _, expected := range want.PropertyValues {
				if strings.EqualFold(have, expected) {
					return true
				}
			}
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// Is the default branch covered?
// -----------------------------------------------------------------------------

// refCoversDefaultBranch decides whether a branch ruleset's ref conditions
// cover the default branch. Without the repository's real default branch name
// only the ~DEFAULT_BRANCH and ~ALL keywords can prove coverage; a pattern such
// as refs/heads/main is never taken as evidence, and ~ALL combined with
// exclusions is unknown.
func refCoversDefaultBranch(r Ruleset, defaultBranch string) tri {
	ref := r.Conditions.RefName
	if ref == nil || len(ref.Include) == 0 {
		return triUnknown
	}
	includeAll, includeDefault := false, false
	for _, pattern := range ref.Include {
		switch pattern {
		case "~ALL":
			includeAll = true
		case "~DEFAULT_BRANCH":
			includeDefault = true
		}
	}
	for _, pattern := range ref.Exclude {
		if pattern == "~DEFAULT_BRANCH" || pattern == "~ALL" {
			return triNo
		}
	}

	if defaultBranch == "" {
		if (includeAll || includeDefault) && len(ref.Exclude) == 0 {
			return triYes
		}
		return triUnknown
	}

	// Slashes in the branch name make * versus ** semantics ambiguous.
	ambiguous := strings.Contains(defaultBranch, "/")
	full := "refs/heads/" + defaultBranch
	included := includeAll || includeDefault
	for _, pattern := range ref.Include {
		if pattern == "~ALL" || pattern == "~DEFAULT_BRANCH" {
			continue
		}
		if globToRegexp(pattern).MatchString(full) {
			included = true
		} else if ambiguous && strings.Contains(pattern, "*") && strings.HasPrefix(pattern, "refs/heads/") {
			return triUnknown
		}
	}
	if !included {
		return triNo
	}
	for _, pattern := range ref.Exclude {
		if globToRegexp(pattern).MatchString(full) {
			return triNo
		}
		if ambiguous && strings.Contains(pattern, "*") {
			return triUnknown
		}
	}
	return triYes
}

// needsRepositoryList reports whether any enforced ruleset needs the repository
// list: either its repository targeting or, for branch rulesets, its default
// branch coverage cannot be decided without repository names.
func needsRepositoryList(rulesets []Ruleset) bool {
	for _, r := range rulesets {
		if !r.isActive() || r.sourceLevel() == "" {
			continue
		}
		if !targetsAllRepositories(r) {
			return true
		}
		if r.Target == targetBranch && refCoversDefaultBranch(r, "") == triUnknown {
			return true
		}
	}
	return false
}

func needsRepositoryProperties(rulesets []Ruleset) bool {
	for _, r := range rulesets {
		if r.isActive() && r.hasPropertyCondition() {
			return true
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// Coverage
// -----------------------------------------------------------------------------

// TargetCoverage counts repositories targeted by enforced rulesets of one
// source (Enterprise or Organization) and target type.
type TargetCoverage struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	Rulesets int    `json:"activeRulesets"`
	Targeted int    `json:"repositoriesTargeted"`
	Unknown  int    `json:"repositoriesUnknown"`
}

// OrgRulesetCoverage shows how many repositories of an organization are
// targeted by enforced rulesets, using only repository names, default branch
// names and custom property values, never repository settings.
type OrgRulesetCoverage struct {
	Org          string `json:"org"`
	Repositories int    `json:"repositories"`
	Archived     int    `json:"archivedRepositories"`
	// Evaluated is the denominator for every count below: non-archived repositories.
	Evaluated int              `json:"evaluatedRepositories"`
	Targets   []TargetCoverage `json:"targeting"`
	// DefaultBranchProven counts repositories where an enforced branch ruleset
	// provably covers the default branch.
	DefaultBranchProven int `json:"defaultBranchCoverageProven"`
	// DefaultBranchUnknown counts repositories without proven coverage where at
	// least one branch ruleset could not be evaluated.
	DefaultBranchUnknown int `json:"defaultBranchCoverageUnknown"`
	// DefaultBranchUncovered counts repositories where every enforced branch
	// ruleset provably does not cover the default branch. It is only meaningful
	// when Complete is true.
	DefaultBranchUncovered int `json:"defaultBranchUncovered"`
	// Complete is false when a list was truncated or a needed input was
	// unavailable; gaps are then not confirmed.
	Complete bool     `json:"complete"`
	Notes    []string `json:"notes,omitempty"`
}

// ProvenPercent is the share of evaluated repositories with proven default
// branch coverage.
func (c OrgRulesetCoverage) ProvenPercent() float64 {
	return percent(c.DefaultBranchProven, c.Evaluated)
}

func (c OrgRulesetCoverage) target(source, target string) *TargetCoverage {
	for i := range c.Targets {
		if c.Targets[i].Source == source && c.Targets[i].Target == target {
			return &c.Targets[i]
		}
	}
	return nil
}

// coverageInput carries everything computeCoverage needs for one organization.
type coverageInput struct {
	Org              string
	TotalRepos       result[int]
	ArchivedRepos    result[int]
	Listed           bool
	Repos            result[repoListing]
	Props            result[propListing]
	Rulesets         []Ruleset
	RulesetsComplete bool
}

type repoListing struct {
	Repos    []repoRef
	Complete bool
}

type propListing struct {
	ByRepo   map[string]map[string][]string
	Complete bool
}

func percent(part, whole int) float64 {
	if whole == 0 {
		return 0
	}
	return float64(part) * 100 / float64(whole)
}

func computeCoverage(in coverageInput) OrgRulesetCoverage {
	cov := OrgRulesetCoverage{Org: in.Org, Complete: true}
	note := func(format string, args ...interface{}) {
		cov.Notes = append(cov.Notes, fmt.Sprintf(format, args...))
	}

	var active []Ruleset
	for _, r := range in.Rulesets {
		if r.isActive() && r.sourceLevel() != "" {
			active = append(active, r)
		}
	}
	if !in.RulesetsComplete {
		cov.Complete = false
		note("the ruleset list was truncated, so some rulesets were not evaluated")
	}
	if !in.TotalRepos.ok() {
		cov.Complete = false
		note("repository count unavailable: %s", describeError(in.TotalRepos.Err))
		return cov
	}
	cov.Repositories = in.TotalRepos.Value
	for _, source := range []string{sourceEnterprise, sourceOrganization} {
		for _, target := range coverageTargets {
			n := 0
			for _, r := range active {
				if r.sourceLevel() == source && r.Target == target {
					n++
				}
			}
			if n > 0 {
				cov.Targets = append(cov.Targets, TargetCoverage{Source: source, Target: target, Rulesets: n})
			}
		}
	}

	if !in.Listed {
		// Every enforced ruleset targets all repositories and its default branch
		// coverage is decided by keywords alone, so no repository list is needed.
		cov.Evaluated = cov.Repositories
		if in.ArchivedRepos.ok() {
			cov.Archived = in.ArchivedRepos.Value
			cov.Evaluated -= cov.Archived
		} else {
			cov.Complete = false
			note("archived repositories could not be excluded: %s", describeError(in.ArchivedRepos.Err))
		}
		for i := range cov.Targets {
			cov.Targets[i].Targeted = cov.Evaluated
		}
		proven := false
		for _, r := range active {
			if r.Target == targetBranch && refCoversDefaultBranch(r, "") == triYes {
				proven = true
			}
		}
		if proven {
			cov.DefaultBranchProven = cov.Evaluated
		} else {
			cov.DefaultBranchUncovered = cov.Evaluated
		}
		return cov
	}

	if !in.Repos.ok() {
		cov.Complete = false
		note("repository list unavailable: %s", describeError(in.Repos.Err))
		return cov
	}
	listing := in.Repos.Value
	if !listing.Complete {
		cov.Complete = false
		note("only the first %d repositories were listed, so counts are lower bounds and gaps are not confirmed", len(listing.Repos))
	}
	propsComplete := in.Props.ok() && in.Props.Value.Complete
	if needsRepositoryProperties(active) {
		switch {
		case !in.Props.ok():
			cov.Complete = false
			note("repository property values unavailable (%s); property based targeting is unknown", describeError(in.Props.Err))
		case !in.Props.Value.Complete:
			cov.Complete = false
			note("repository property values were truncated; property based targeting is unknown")
		}
	}

	for _, repo := range listing.Repos {
		if repo.IsArchived {
			cov.Archived++
			continue
		}
		cov.Evaluated++
		var props map[string][]string
		if propsComplete {
			props = in.Props.Value.ByRepo[strings.ToLower(repo.Name)]
		}
		defaultBranch := ""
		if repo.DefaultBranchRef != nil {
			defaultBranch = repo.DefaultBranchRef.Name
		}

		defaultCover := triNo
		for _, r := range active {
			targeted := repoTargeted(r, repo, props, propsComplete)
			if t := cov.target(r.sourceLevel(), r.Target); t != nil {
				switch targeted {
				case triYes:
					t.Targeted++
				case triUnknown:
					t.Unknown++
				}
			}
			if r.Target == targetBranch {
				defaultCover = or3(defaultCover, and3(targeted, refCoversDefaultBranch(r, defaultBranch)))
			}
		}
		switch defaultCover {
		case triYes:
			cov.DefaultBranchProven++
		case triUnknown:
			cov.DefaultBranchUnknown++
		default:
			cov.DefaultBranchUncovered++
		}
	}
	if cov.DefaultBranchUnknown > 0 {
		note("%d repositories have rulesets whose targeting or default branch coverage could not be determined", cov.DefaultBranchUnknown)
	}
	return cov
}

// confirmedGap reports whether the numbers support calling uncovered
// repositories a gap: complete data and no undecided repositories.
func (c OrgRulesetCoverage) confirmedGap() bool {
	return c.Complete && c.DefaultBranchUnknown == 0 && c.Evaluated > 0
}

// describeTargeting summarises which repositories a ruleset targets.
func describeTargeting(r Ruleset) string {
	c := r.Conditions
	var parts []string
	switch {
	case r.hasNameCondition():
		parts = append(parts, "repositories: "+joinLimited(c.RepositoryName.Include, 4))
	case !r.hasIDCondition() && !r.hasPropertyCondition():
		parts = append(parts, "targeting not recognised")
	}
	if c.RepositoryName != nil && len(c.RepositoryName.Exclude) > 0 {
		parts = append(parts, "excluding: "+joinLimited(c.RepositoryName.Exclude, 4))
	}
	if r.hasPropertyCondition() {
		var props []string
		for _, p := range c.RepositoryProperty.Include {
			props = append(props, p.Name+"="+strings.Join(p.PropertyValues, "|"))
		}
		for _, p := range c.RepositoryProperty.Exclude {
			props = append(props, "not "+p.Name+"="+strings.Join(p.PropertyValues, "|"))
		}
		parts = append(parts, "properties: "+strings.Join(props, ", "))
	}
	if r.hasIDCondition() {
		parts = append(parts, fmt.Sprintf("%d selected repositories", len(c.RepositoryID.RepositoryIDs)))
	}
	if (r.Target == targetBranch || r.Target == targetTag) && c.RefName != nil {
		if len(c.RefName.Include) > 0 {
			parts = append(parts, "refs: "+joinLimited(c.RefName.Include, 3))
		}
		if len(c.RefName.Exclude) > 0 {
			parts = append(parts, "excluding refs: "+joinLimited(c.RefName.Exclude, 3))
		}
	}
	return strings.Join(parts, "; ")
}

// bypassIssue is a ruleset bypass that weakens enforcement.
type bypassIssue struct {
	Severity Severity
	Detail   string
}

// rulesetBypassIssues lists bypass actors that can always skip an enforced ruleset.
func rulesetBypassIssues(r Ruleset) []bypassIssue {
	if !r.isActive() {
		return nil
	}
	var issues []bypassIssue
	for _, actor := range r.BypassActors.Nodes {
		if actor.BypassMode != "ALWAYS" {
			continue
		}
		switch {
		case actor.DeployKey:
			issues = append(issues, bypassIssue{severityMedium, "deploy keys can always bypass"})
		case actor.RepositoryRole != "":
			sev := severityLow
			switch strings.ToLower(actor.RepositoryRole) {
			case "write", "maintain", "admin":
				sev = severityMedium
			}
			issues = append(issues, bypassIssue{sev, fmt.Sprintf("the %s repository role can always bypass", actor.RepositoryRole)})
		case actor.OrganizationAdmin:
			issues = append(issues, bypassIssue{severityLow, "organization admins can always bypass"})
		case actor.EnterpriseOwner:
			issues = append(issues, bypassIssue{severityLow, "enterprise owners can always bypass"})
		case actor.EnterpriseRole:
			issues = append(issues, bypassIssue{severityLow, "an enterprise role can always bypass"})
		case actor.Actor != nil:
			name := actor.Actor.Name
			if name == "" {
				name = actor.Actor.Slug
			}
			issues = append(issues, bypassIssue{severityLow, fmt.Sprintf("%s %q can always bypass", strings.ToLower(actor.Actor.TypeName), name)})
		}
	}
	return issues
}
