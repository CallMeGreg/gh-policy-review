package cmd

import (
	"errors"
	"fmt"
	"strings"
)

type actionIssue struct {
	ID             string
	Domain         Domain
	Severity       Severity
	Title          string
	Detail         string
	Recommendation string
}

// checkGap is a check that could not run.
type checkGap struct {
	Check string
	Err   error
}

func skipped(err error) bool { return errors.Is(err, errNotApplicable) }

func mapResult[A, B any](r result[A], convert func(A) B) result[B] {
	if r.Err != nil {
		return failResult[B](r.Err)
	}
	return okResult(convert(r.Value))
}

// actionsPerm is the part of the Actions permissions shared by the enterprise
// and organization endpoints.
type actionsPerm struct {
	Allowed    string
	ShaPinning bool
}

type actionsView struct {
	Perms    result[actionsPerm]
	Workflow result[workflowPermissions]
	Selected result[selectedActions]
	Approval result[forkApproval]
	Fork     result[forkPrivateSettings]
}

// actionsNeeds decides which organization level Actions settings still have to
// be read: a setting the enterprise already enforces securely cannot be
// loosened by an organization, so it is not read again.
func actionsNeeds(e *enterpriseData) orgActionsNeeds {
	n := orgActionsNeeds{Permissions: true, Workflow: true, ForkApproval: true, ForkPrivate: true}
	if p := e.ActionsPermissions; p.ok() && p.Value.AllowedActions != "all" && p.Value.ShaPinningRequired {
		n.Permissions = false
	}
	if w := e.ActionsWorkflow; w.ok() && w.Value.DefaultWorkflowPermissions == "read" && !w.Value.CanApprovePullRequestReviews {
		n.Workflow = false
	}
	if a := e.ActionsForkApproval; a.ok() && a.Value.ApprovalPolicy == "all_external_contributors" {
		n.ForkApproval = false
	}
	if f := e.ActionsForkPrivate; f.ok() && !f.Value.RunWorkflowsFromForkPullRequests {
		n.ForkPrivate = false
	}
	return n
}

// enterpriseRestrictsActions reports which Actions permission settings the
// enterprise already restricts, so organization values are not judged for them.
func enterpriseRestrictsActions(e *enterpriseData) (allowed, sha bool) {
	if p := e.ActionsPermissions; p.ok() {
		return p.Value.AllowedActions != "all", p.Value.ShaPinningRequired
	}
	return false, false
}

// actionIssues evaluates one Actions policy scope (the enterprise or an
// organization). skipAllowed and skipSha are set when a higher level already
// enforces that setting.
func actionIssues(v actionsView, skipAllowed, skipSha bool) ([]actionIssue, []checkGap) {
	var issues []actionIssue
	var gaps []checkGap
	note := func(check string, err error) {
		if err != nil && !skipped(err) {
			gaps = append(gaps, checkGap{check, err})
		}
	}
	issue := func(id string, sev Severity, title, detail, recommendation string) {
		issues = append(issues, actionIssue{ID: id, Domain: domainCICD, Severity: sev, Title: title, Detail: detail, Recommendation: recommendation})
	}

	note("Actions permissions", v.Perms.Err)
	if v.Perms.ok() {
		p := v.Perms.Value
		if !skipAllowed {
			switch p.Allowed {
			case "all":
				issue("CICD-ACTIONS-ALLOW-ALL", severityHigh,
					"Any action or reusable workflow can run",
					"Actions and reusable workflows from any repository on GitHub are allowed.",
					"Restrict Actions to actions created by GitHub, verified creators and an explicit allow list of trusted repositories.")
			case "selected":
				note("Allowed actions list", v.Selected.Err)
				if v.Selected.ok() {
					var wide []string
					for _, pattern := range v.Selected.Value.PatternsAllowed {
						if t := strings.TrimSpace(pattern); t == "*" || t == "*/*" || t == "*/*@*" {
							wide = append(wide, pattern)
						}
					}
					if len(wide) > 0 {
						issue("CICD-ACTIONS-ALLOW-WILDCARD", severityHigh,
							"The allowed actions list contains a wildcard that allows everything",
							"Patterns: "+strings.Join(wide, ", "),
							"Replace the wildcard with the specific owners and repositories you trust.")
					}
				}
			}
		}
		if !skipSha && !p.ShaPinning && p.Allowed != "local_only" {
			issue("CICD-ACTIONS-SHA-PINNING", severityMedium,
				"Actions are not required to be pinned to a full commit SHA",
				"Workflows may reference actions by mutable tags or branches.",
				"Require actions to be pinned to a full-length commit SHA so a compromised tag cannot change what runs.")
		}
	}

	note("Default workflow token permissions", v.Workflow.Err)
	if v.Workflow.ok() {
		w := v.Workflow.Value
		if w.DefaultWorkflowPermissions == "write" {
			issue("CICD-TOKEN-DEFAULT-WRITE", severityHigh,
				"The default GITHUB_TOKEN has read and write permissions",
				"Workflows receive write access to repository contents unless they restrict the token.",
				"Set the default workflow permissions to read-only and grant extra permissions per workflow.")
		}
		if w.CanApprovePullRequestReviews {
			issue("CICD-ACTIONS-APPROVE-PRS", severityMedium,
				"GitHub Actions can create and approve pull requests",
				"A workflow can approve pull requests, which can bypass required human review.",
				"Disable \"Allow GitHub Actions to create and approve pull requests\".")
		}
	}

	note("Approval for workflows from forks", v.Approval.Err)
	if v.Approval.ok() {
		switch v.Approval.Value.ApprovalPolicy {
		case "first_time_contributors_new_to_github":
			issue("CICD-FORK-APPROVAL", severityMedium,
				"Fork pull request workflows run without approval for most contributors",
				"Approval is only required for contributors who are new to GitHub.",
				"Require approval for all external contributors before workflows from forks run.")
		case "first_time_contributors":
			issue("CICD-FORK-APPROVAL", severityLow,
				"Fork pull request workflows run without approval for returning contributors",
				"Approval is only required for first-time contributors to the repository.",
				"Require approval for all external contributors before workflows from forks run.")
		}
	}

	note("Workflows from forks of private repositories", v.Fork.Err)
	if v.Fork.ok() && v.Fork.Value.RunWorkflowsFromForkPullRequests {
		f := v.Fork.Value
		issue("CICD-FORK-PRIVATE-WORKFLOWS", severityMedium,
			"Workflows run for pull requests from forks of private repositories",
			"Fork pull request workflows are enabled for private repositories.",
			"Disable fork pull request workflows for private repositories unless they are needed.")
		if f.SendWriteTokensToWorkflows {
			issue("CICD-FORK-WRITE-TOKENS", severityHigh,
				"Fork pull requests of private repositories receive write tokens",
				"Workflows triggered from forks get a GITHUB_TOKEN with write permissions.",
				"Do not send write tokens to workflows triggered from forks.")
		}
		if f.SendSecretsAndVariables {
			issue("CICD-FORK-SECRETS", severityHigh,
				"Fork pull requests of private repositories receive secrets and variables",
				"Workflows triggered from forks can read repository secrets.",
				"Do not send secrets and variables to workflows triggered from forks.")
		}
	}
	return issues, gaps
}

func issueSeverity(issues []actionIssue, ids ...string) Severity {
	var top Severity
	for _, i := range issues {
		for _, id := range ids {
			if i.ID == id && i.Severity > top {
				top = i.Severity
			}
		}
	}
	return top
}

func statusFromSeverity(sev Severity) string {
	switch {
	case sev >= severityMedium:
		return "Gap"
	case sev > severityNone:
		return "Review"
	}
	return "OK"
}

// -----------------------------------------------------------------------------
// Enterprise Actions
// -----------------------------------------------------------------------------

// allOrgsReviewed reports whether every enterprise organization was reviewed, in
// which case organization level findings replace "not enforced" enterprise ones.
func (b *builder) allOrgsReviewed() bool {
	return b.orgsReviewed() && len(b.orgs) >= b.ent.OrgCount
}

func (b *builder) evalEnterpriseActions() {
	e := b.ent
	view := actionsView{
		Perms: mapResult(e.ActionsPermissions, func(p enterpriseActionsPermissions) actionsPerm {
			return actionsPerm{Allowed: p.AllowedActions, ShaPinning: p.ShaPinningRequired}
		}),
		Workflow: e.ActionsWorkflow, Selected: e.ActionsSelected, Approval: e.ActionsForkApproval, Fork: e.ActionsForkPrivate,
	}
	issues, gaps := actionIssues(view, false, false)
	for _, g := range gaps {
		b.gap(g.Check, "", g.Err)
	}
	if !b.allOrgsReviewed() {
		for _, i := range issues {
			b.add(Finding{
				ID: i.ID, Domain: i.Domain, Severity: i.Severity, Scope: "Enterprise policy (organizations may be stricter)",
				Title: i.Title, Detail: i.Detail, Recommendation: i.Recommendation,
			})
		}
	}
	orgNote := ""
	if b.allOrgsReviewed() {
		orgNote = "Organizations evaluated individually"
	}

	if e.ActionsPermissions.ok() {
		p := e.ActionsPermissions.Value
		b.row(PolicyRow{Domain: domainCICD, Policy: "Allowed actions and reusable workflows", Enterprise: strings.ReplaceAll(p.AllowedActions, "_", " "),
			Enforced: p.AllowedActions != "all", Orgs: orgNote, Status: statusFromSeverity(issueSeverity(issues, "CICD-ACTIONS-ALLOW-ALL", "CICD-ACTIONS-ALLOW-WILDCARD"))})
		b.row(PolicyRow{Domain: domainCICD, Policy: "Require actions pinned to a full commit SHA", Enterprise: yesNo(p.ShaPinningRequired),
			Enforced: p.ShaPinningRequired, Orgs: orgNote, Status: statusFromSeverity(issueSeverity(issues, "CICD-ACTIONS-SHA-PINNING"))})
	} else {
		b.row(PolicyRow{Domain: domainCICD, Policy: "Allowed actions and reusable workflows", Enterprise: "Unknown", Status: "Not evaluated"})
	}
	if e.ActionsWorkflow.ok() {
		w := e.ActionsWorkflow.Value
		b.row(PolicyRow{Domain: domainCICD, Policy: "Default GITHUB_TOKEN permissions", Enterprise: w.DefaultWorkflowPermissions,
			Enforced: w.DefaultWorkflowPermissions == "read", Orgs: orgNote, Status: statusFromSeverity(issueSeverity(issues, "CICD-TOKEN-DEFAULT-WRITE"))})
		b.row(PolicyRow{Domain: domainCICD, Policy: "Actions can create and approve pull requests", Enterprise: yesNo(w.CanApprovePullRequestReviews),
			Enforced: !w.CanApprovePullRequestReviews, Orgs: orgNote, Status: statusFromSeverity(issueSeverity(issues, "CICD-ACTIONS-APPROVE-PRS"))})
	} else {
		b.row(PolicyRow{Domain: domainCICD, Policy: "Default GITHUB_TOKEN permissions", Enterprise: "Unknown", Status: "Not evaluated"})
	}
	if e.ActionsForkApproval.ok() {
		b.row(PolicyRow{Domain: domainCICD, Policy: "Approval for workflows from fork pull requests", Enterprise: strings.ReplaceAll(e.ActionsForkApproval.Value.ApprovalPolicy, "_", " "),
			Enforced: e.ActionsForkApproval.Value.ApprovalPolicy == "all_external_contributors", Orgs: orgNote, Status: statusFromSeverity(issueSeverity(issues, "CICD-FORK-APPROVAL"))})
	} else {
		b.row(PolicyRow{Domain: domainCICD, Policy: "Approval for workflows from fork pull requests", Enterprise: "Unknown", Status: "Not evaluated"})
	}
	if e.ActionsForkPrivate.ok() {
		b.row(PolicyRow{Domain: domainCICD, Policy: "Run workflows from fork pull requests in private repositories", Enterprise: yesNo(e.ActionsForkPrivate.Value.RunWorkflowsFromForkPullRequests),
			Enforced: !e.ActionsForkPrivate.Value.RunWorkflowsFromForkPullRequests, Orgs: orgNote,
			Status: statusFromSeverity(issueSeverity(issues, "CICD-FORK-PRIVATE-WORKFLOWS", "CICD-FORK-WRITE-TOKENS", "CICD-FORK-SECRETS"))})
	} else {
		b.row(PolicyRow{Domain: domainCICD, Policy: "Run workflows from fork pull requests in private repositories", Enterprise: "Unknown", Status: "Not evaluated"})
	}
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// -----------------------------------------------------------------------------
// Runners and network architecture
// -----------------------------------------------------------------------------

type runnerView struct {
	Level   string // "enterprise" or "organization"
	Groups  result[pageList[runnerGroup]]
	Runners result[pageList[runner]]
}

func runnerIssues(v runnerView) ([]actionIssue, []checkGap) {
	var (
		issues []actionIssue
		gaps   []checkGap
	)
	note := func(check string, err error) {
		if err != nil && !skipped(err) {
			gaps = append(gaps, checkGap{check, err})
		}
	}
	issue := func(id string, sev Severity, title, detail, rec string) {
		issues = append(issues, actionIssue{ID: id, Domain: domainNetwork, Severity: sev, Title: title, Detail: detail, Recommendation: rec})
	}

	note("Self-hosted runners", v.Runners.Err)
	note("Runner groups", v.Groups.Err)

	perGroup := map[int]int{}
	if v.Runners.ok() {
		known, persistent := 0, 0
		for _, r := range v.Runners.Value.Items {
			perGroup[r.RunnerGroupID]++
			if r.Ephemeral != nil {
				known++
				if !*r.Ephemeral {
					persistent++
				}
			}
		}
		if persistent > 0 {
			issue("NET-RUNNER-PERSISTENT", severityLow, "Self-hosted runners are not ephemeral",
				fmt.Sprintf("%d of %d self-hosted runners reuse their environment between jobs.", persistent, known),
				"Use ephemeral, just-in-time runners so a job cannot read state left behind by a previous job.")
		}
	}

	if v.Groups.ok() {
		var publicGroups []string
		severity := severityMedium
		for _, g := range v.Groups.Value.Items {
			if g.Inherited {
				continue
			}
			if g.AllowsPublicRepositories {
				label := g.Name
				if n := perGroup[g.ID]; n > 0 {
					label = fmt.Sprintf("%s (%d runners)", g.Name, n)
					severity = severityHigh
				}
				publicGroups = append(publicGroups, label)
			}
			if g.Default && g.Visibility == "all" && perGroup[g.ID] > 0 {
				sev, scope := severityLow, "every repository in the organization"
				if v.Level == "enterprise" {
					sev, scope = severityMedium, "every organization in the enterprise"
				}
				issue("NET-RUNNER-GROUP-DEFAULT-OPEN", sev, "Self-hosted runners sit in the default runner group, open to everyone",
					fmt.Sprintf("The default runner group (%d runners) is available to %s.", perGroup[g.ID], scope),
					"Move runners into dedicated runner groups limited to the repositories and workflows that need them.")
			}
		}
		if len(publicGroups) > 0 {
			issue("NET-RUNNER-GROUP-PUBLIC", severity, "Runner groups allow public repositories",
				"Groups: "+joinLimited(publicGroups, 8),
				"Do not let public repositories use self-hosted runners: anyone can open a pull request that runs code on them.")
		}
	}
	return issues, gaps
}

func (b *builder) evalEnterpriseRunners() {
	e := b.ent
	issues, gaps := runnerIssues(runnerView{Level: "enterprise", Groups: e.RunnerGroups, Runners: e.Runners})
	for _, g := range gaps {
		b.gap(g.Check, "", g.Err)
	}
	for _, i := range issues {
		b.add(Finding{ID: i.ID, Domain: i.Domain, Severity: i.Severity, Title: i.Title, Detail: i.Detail, Recommendation: i.Recommendation})
	}
}
