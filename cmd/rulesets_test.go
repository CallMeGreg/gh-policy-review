package cmd

import (
	"errors"
	"strings"
	"testing"
)

func TestRefCoverageNeverAssumesMainIsTheDefaultBranch(t *testing.T) {
	r := newRuleset(t, rsOpts{Name: "main only", NameInclude: allRepos, RefInclude: []string{"refs/heads/main"}})

	cov := coverageFor(t, []Ruleset{r}, repos(true,
		repo("on-main", "main", false),
		repo("on-trunk", "trunk", false),
		repo("unknown-default", "", false),
	), okResult(propListing{}))

	if cov.DefaultBranchProven != 1 {
		t.Errorf("proven = %d, want 1 (only the repository whose default branch is main)", cov.DefaultBranchProven)
	}
	if cov.DefaultBranchUnknown != 1 {
		t.Errorf("unknown = %d, want 1 (default branch name not known)", cov.DefaultBranchUnknown)
	}
	if cov.DefaultBranchUncovered != 1 {
		t.Errorf("uncovered = %d, want 1 (default branch is trunk)", cov.DefaultBranchUncovered)
	}
	if cov.confirmedGap() {
		t.Error("an unknown repository must prevent a confirmed gap")
	}
}

func TestRefCoverageKeywordsAndExclusions(t *testing.T) {
	tests := []struct {
		name          string
		include       []string
		exclude       []string
		defaultBranch string
		want          tri
	}{
		{"default branch keyword", []string{"~DEFAULT_BRANCH"}, nil, "", triYes},
		{"default branch keyword excluded", []string{"~ALL"}, []string{"~DEFAULT_BRANCH"}, "main", triNo},
		{"all branches, no exclusions, name unknown", []string{"~ALL"}, nil, "", triYes},
		{"all branches with exclusions, name unknown", []string{"~ALL"}, []string{"refs/heads/release/*"}, "", triUnknown},
		{"all branches with exclusions, default not excluded", []string{"~ALL"}, []string{"refs/heads/release/*"}, "main", triYes},
		{"all branches with exclusions, default excluded", []string{"~ALL"}, []string{"refs/heads/main"}, "main", triNo},
		{"wildcard exclusion on a name with a slash is ambiguous", []string{"~ALL"}, []string{"refs/heads/dev*"}, "dev/x", triUnknown},
		{"literal main, default trunk", []string{"refs/heads/main"}, nil, "trunk", triNo},
		{"literal main, default main", []string{"refs/heads/main"}, nil, "main", triYes},
		{"literal main, default unknown", []string{"refs/heads/main"}, nil, "", triUnknown},
		{"pattern matches default", []string{"refs/heads/rel*"}, nil, "release", triYes},
		{"no ref condition", nil, nil, "main", triUnknown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := newRuleset(t, rsOpts{Name: "r", NameInclude: allRepos, RefInclude: tc.include, RefExclude: tc.exclude})
			if tc.include == nil {
				r.Conditions.RefName = nil
			}
			if got := refCoversDefaultBranch(r, tc.defaultBranch); got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestArchivedDenominatorWithoutRepositoryList(t *testing.T) {
	r := newRuleset(t, rsOpts{Name: "all", NameInclude: allRepos, RefInclude: []string{"~DEFAULT_BRANCH"}})
	if needsRepositoryList([]Ruleset{r}) {
		t.Fatal("a ruleset that provably targets everything should not need the repository list")
	}
	cov := computeCoverage(coverageInput{
		Org: "acme", TotalRepos: okResult(10), ArchivedRepos: okResult(3),
		Rulesets: []Ruleset{r}, RulesetsComplete: true,
	})
	if cov.Evaluated != 7 || cov.Archived != 3 || cov.DefaultBranchProven != 7 {
		t.Errorf("evaluated=%d archived=%d proven=%d, want 7, 3, 7", cov.Evaluated, cov.Archived, cov.DefaultBranchProven)
	}
	if !cov.Complete {
		t.Error("coverage should be complete")
	}

	cov = computeCoverage(coverageInput{
		Org: "acme", TotalRepos: okResult(10), ArchivedRepos: failResult[int](errors.New("denied")),
		Rulesets: []Ruleset{r}, RulesetsComplete: true,
	})
	if cov.Complete || cov.confirmedGap() {
		t.Error("an unknown archived count must make the result incomplete")
	}
}

func TestArchivedDenominatorWithRepositoryList(t *testing.T) {
	r := newRuleset(t, rsOpts{Name: "r", NameInclude: allRepos, RefInclude: []string{"refs/heads/main"}})
	cov := coverageFor(t, []Ruleset{r}, repos(true,
		repo("a", "main", false), repo("b", "main", false), repo("old", "main", true), repo("older", "master", true),
	), okResult(propListing{}))
	if cov.Evaluated != 2 || cov.Archived != 2 || cov.DefaultBranchProven != 2 || cov.DefaultBranchUncovered != 0 {
		t.Errorf("evaluated=%d archived=%d proven=%d uncovered=%d", cov.Evaluated, cov.Archived, cov.DefaultBranchProven, cov.DefaultBranchUncovered)
	}
}

func TestTruncatedRepositoryListIsNotAConfirmedGap(t *testing.T) {
	r := newRuleset(t, rsOpts{Name: "r", NameInclude: []string{"app-*"}, RefInclude: []string{"~DEFAULT_BRANCH"}})
	cov := coverageFor(t, []Ruleset{r}, repos(false, repo("tool", "main", false), repo("app-1", "main", false)), okResult(propListing{}))
	if cov.Complete {
		t.Error("a truncated listing must set Complete=false")
	}
	if cov.confirmedGap() {
		t.Error("a truncated listing must not produce a confirmed gap")
	}
	if !strings.Contains(strings.Join(cov.Notes, " "), "lower bounds") {
		t.Errorf("notes should explain the truncation: %v", cov.Notes)
	}
}

func TestIncompleteRulesetListIsNotAConfirmedGap(t *testing.T) {
	cov := computeCoverage(coverageInput{
		Org: "acme", TotalRepos: okResult(5), ArchivedRepos: okResult(0), Rulesets: nil, RulesetsComplete: false,
	})
	if cov.Complete || cov.confirmedGap() {
		t.Error("ruleset pages that were cut off must make coverage incomplete")
	}
}

func TestPropertyConditionsNeedPropertyData(t *testing.T) {
	r := newRuleset(t, rsOpts{
		Name: "prod", NameInclude: allRepos, RefInclude: []string{"~DEFAULT_BRANCH"},
		PropInclude: []propertyTarget{{Name: "env", PropertyValues: []string{"prod"}}},
	})
	list := repos(true, repo("api", "main", false), repo("web", "main", false), repo("lab", "main", false))

	missing := coverageFor(t, []Ruleset{r}, list, failResult[propListing](errors.New("403")))
	if missing.DefaultBranchUnknown != 3 || missing.DefaultBranchUncovered != 0 || missing.Complete {
		t.Errorf("without property data every repository is unknown: %+v", missing)
	}

	props := okResult(propListing{Complete: true, ByRepo: map[string]map[string][]string{
		"api": {"env": {"prod"}},
		"web": {"env": {"prod", "dr"}},
		"lab": {"env": {"dev"}},
	}})
	with := coverageFor(t, []Ruleset{r}, list, props)
	if with.DefaultBranchProven != 2 || with.DefaultBranchUncovered != 1 || with.DefaultBranchUnknown != 0 || !with.Complete {
		t.Errorf("with property data: %+v", with)
	}

	partial := coverageFor(t, []Ruleset{r}, list, okResult(propListing{Complete: false, ByRepo: props.Value.ByRepo}))
	if partial.DefaultBranchUnknown != 3 || partial.Complete {
		t.Errorf("truncated property data must leave repositories unknown: %+v", partial)
	}
}

func TestPropertyExcludeAndNameExclude(t *testing.T) {
	r := newRuleset(t, rsOpts{
		Name: "r", NameInclude: allRepos, NameExclude: []string{"sandbox-*"}, RefInclude: []string{"~DEFAULT_BRANCH"},
		PropExclude: []propertyTarget{{Name: "tier", PropertyValues: []string{"experimental"}}},
	})
	props := okResult(propListing{Complete: true, ByRepo: map[string]map[string][]string{
		"exp": {"tier": {"experimental"}},
	}})
	cov := coverageFor(t, []Ruleset{r}, repos(true, repo("core", "main", false), repo("sandbox-1", "main", false), repo("exp", "main", false)), props)
	if cov.DefaultBranchProven != 1 || cov.DefaultBranchUncovered != 2 {
		t.Errorf("proven=%d uncovered=%d, want 1 and 2", cov.DefaultBranchProven, cov.DefaultBranchUncovered)
	}
}

func TestRepositoryIDCondition(t *testing.T) {
	r := newRuleset(t, rsOpts{Name: "ids", IDs: []string{"R_one"}, RefInclude: []string{"~DEFAULT_BRANCH"}})
	cov := coverageFor(t, []Ruleset{r}, repos(true, repo("one", "main", false), repo("two", "main", false)), okResult(propListing{}))
	if cov.DefaultBranchProven != 1 || cov.DefaultBranchUncovered != 1 {
		t.Errorf("proven=%d uncovered=%d", cov.DefaultBranchProven, cov.DefaultBranchUncovered)
	}
}

func TestUnsupportedConditionsAreUnknownNotGaps(t *testing.T) {
	r := newRuleset(t, rsOpts{Name: "mystery", RefInclude: []string{"~DEFAULT_BRANCH"}})
	cov := coverageFor(t, []Ruleset{r}, repos(true, repo("a", "main", false)), okResult(propListing{}))
	if cov.DefaultBranchUnknown != 1 || cov.DefaultBranchUncovered != 0 || cov.confirmedGap() {
		t.Errorf("a ruleset without a recognised repository condition must be unknown: %+v", cov)
	}
}

func TestNonBranchTargetsAndSourcesAreReportedSeparately(t *testing.T) {
	enterpriseBranch := newRuleset(t, rsOpts{Name: "ent branch", Source: sourceEnterprise, NameInclude: []string{"app-*"}, RefInclude: []string{"~DEFAULT_BRANCH"}})
	orgBranch := newRuleset(t, rsOpts{Name: "org branch", Source: sourceOrganization, NameInclude: []string{"lib-*"}, RefInclude: []string{"~DEFAULT_BRANCH"}})
	tag := newRuleset(t, rsOpts{Name: "tags", Target: targetTag, Source: sourceEnterprise, NameInclude: allRepos, RefInclude: []string{"~ALL"}})
	push := newRuleset(t, rsOpts{Name: "push", Target: targetPush, Source: sourceOrganization, NameInclude: []string{"app-*"}})
	disabled := newRuleset(t, rsOpts{Name: "off", Enforcement: "DISABLED", NameInclude: allRepos, RefInclude: []string{"~ALL"}})
	evaluate := newRuleset(t, rsOpts{Name: "dry run", Enforcement: "EVALUATE", NameInclude: allRepos, RefInclude: []string{"~ALL"}})

	cov := coverageFor(t, []Ruleset{enterpriseBranch, orgBranch, tag, push, disabled, evaluate},
		repos(true, repo("app-1", "main", false), repo("app-2", "main", false), repo("lib-1", "main", false), repo("misc", "main", false)),
		okResult(propListing{}))

	want := map[string][2]int{ // source/target -> rulesets, repositories
		"Enterprise/BRANCH":   {1, 2},
		"Organization/BRANCH": {1, 1},
		"Enterprise/TAG":      {1, 4},
		"Organization/PUSH":   {1, 2},
	}
	if len(cov.Targets) != len(want) {
		t.Fatalf("targets = %+v, want %d entries (disabled and evaluate rulesets are not enforced)", cov.Targets, len(want))
	}
	for _, target := range cov.Targets {
		key := target.Source + "/" + target.Target
		if got := [2]int{target.Rulesets, target.Targeted}; got != want[key] {
			t.Errorf("%s: rulesets, repositories = %v, want %v", key, got, want[key])
		}
	}
	if cov.DefaultBranchProven != 3 || cov.DefaultBranchUncovered != 1 {
		t.Errorf("default branch proven=%d uncovered=%d, want 3 and 1 (tag and push rulesets do not cover branches)", cov.DefaultBranchProven, cov.DefaultBranchUncovered)
	}
}

func TestBypassIssues(t *testing.T) {
	r := newRuleset(t, rsOpts{Name: "r", NameInclude: allRepos, RefInclude: []string{"~ALL"}, Bypass: []map[string]interface{}{
		{"bypassMode": "ALWAYS", "repositoryRoleName": "write"},
		{"bypassMode": "ALWAYS", "organizationAdmin": true},
		{"bypassMode": "PULL_REQUEST", "repositoryRoleName": "admin"},
	}})
	issues := rulesetBypassIssues(r)
	if len(issues) != 2 {
		t.Fatalf("issues = %+v, want 2 (pull request only bypass is acceptable)", issues)
	}
	if issues[0].Severity != severityMedium || issues[1].Severity != severityLow {
		t.Errorf("severities = %v, %v", issues[0].Severity, issues[1].Severity)
	}
	r.Enforcement = "EVALUATE"
	if len(rulesetBypassIssues(r)) != 0 {
		t.Error("rulesets that are not enforced have no bypass findings")
	}
}
