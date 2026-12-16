package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pterm/pterm"
)

// -----------------------------------------------------------------------------
// JSON and files
// -----------------------------------------------------------------------------

// RenderJSON returns the report as indented JSON.
func RenderJSON(r *Report) ([]byte, error) {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encoding the report as JSON: %w", err)
	}
	return append(data, '\n'), nil
}

// WriteReportFile writes data to path, creating parent directories.
func WriteReportFile(path string, data []byte) error {
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("creating directory for %s: %w", path, err)
		}
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}

// -----------------------------------------------------------------------------
// Markdown
// -----------------------------------------------------------------------------

func mdCell(text string) string {
	text = strings.ReplaceAll(text, "|", "\\|")
	text = strings.ReplaceAll(text, "\r\n", " ")
	text = strings.ReplaceAll(text, "\n", " ")
	if text == "" {
		return " "
	}
	return text
}

func mdTable(sb *strings.Builder, header []string, rows [][]string) {
	sb.WriteString("| " + strings.Join(header, " | ") + " |\n")
	sb.WriteString("|" + strings.Repeat(" --- |", len(header)) + "\n")
	for _, row := range rows {
		cells := make([]string, len(row))
		for i, cell := range row {
			cells[i] = mdCell(cell)
		}
		sb.WriteString("| " + strings.Join(cells, " | ") + " |\n")
	}
	sb.WriteString("\n")
}

var severityOrder = []Severity{severityCritical, severityHigh, severityMedium, severityLow, severityInfo}

// RenderMarkdown renders the full report.
func RenderMarkdown(r *Report) string {
	var sb strings.Builder
	m := r.Metadata

	fmt.Fprintf(&sb, "# GitHub policy review: %s\n\n", m.Enterprise)
	mdTable(&sb, []string{"Item", "Value"}, [][]string{
		{"Enterprise", fmt.Sprintf("%s (%s)", m.Enterprise, m.EnterpriseName)},
		{"Host", m.Host},
		{"Deployment", deploymentSummary(m.Deployment)},
		{"Generated", m.GeneratedAt.UTC().Format("2006-01-02 15:04 MST")},
		{"Tool version", m.Version},
		{"Organizations", fmt.Sprintf("%d reviewed of %d in the enterprise", m.OrgsReviewed, m.OrgsTotal)},
	})
	for _, note := range m.Notes {
		fmt.Fprintf(&sb, "> **Note:** %s\n\n", note)
	}

	sb.WriteString("## Executive summary\n\n")
	var counts [][]string
	for _, sev := range severityOrder {
		counts = append(counts, []string{sev.String(), fmt.Sprint(r.Summary.Counts[sev.String()])})
	}
	mdTable(&sb, []string{"Severity", "Findings"}, counts)
	top := 0
	for _, f := range r.Findings {
		if f.Severity < severityHigh {
			continue
		}
		if top == 0 {
			sb.WriteString("Most urgent findings:\n\n")
		}
		fmt.Fprintf(&sb, "- **%s** (%s): %s\n", f.Severity, f.Scope, f.Title)
		top++
		if top == 10 {
			break
		}
	}
	if top > 0 {
		sb.WriteString("\n")
	} else {
		sb.WriteString("No Critical or High findings were raised from the data that could be read. Review the \"not evaluated\" section before relying on that.\n\n")
	}
	if len(r.NotEvaluated) > 0 {
		fmt.Fprintf(&sb, "%d check(s) could not be evaluated; see [Checks that could not be evaluated](#checks-that-could-not-be-evaluated).\n\n", len(r.NotEvaluated))
	}

	renderFindings(&sb, r)
	renderPolicyMatrix(&sb, r)
	renderInventory(&sb, r)
	renderOptional(&sb, r)
	renderManualReview(&sb, r)
	renderRulesets(&sb, r)
	renderScorecards(&sb, r)
	renderNotEvaluated(&sb, r)
	renderAppendix(&sb, r)
	return sb.String()
}

func deploymentSummary(d Deployment) string {
	text := d.Label
	if d.Version != "" {
		text += ", version " + d.Version
	}
	if d.Evidence != "" {
		text += " (" + d.Evidence + ")"
	}
	return text
}

func renderFindings(sb *strings.Builder, r *Report) {
	sb.WriteString("## Findings\n\n")
	if len(r.Findings) == 0 {
		sb.WriteString("No findings.\n\n")
		return
	}
	for _, domain := range allDomains {
		var findings []Finding
		for _, f := range r.Findings {
			if f.Domain == domain {
				findings = append(findings, f)
			}
		}
		if len(findings) == 0 {
			continue
		}
		fmt.Fprintf(sb, "### %s\n\n", domain)
		var rows [][]string
		for _, f := range findings {
			rows = append(rows, []string{f.Severity.String(), f.ID, f.Scope, f.Title})
		}
		mdTable(sb, []string{"Severity", "ID", "Scope", "Finding"}, rows)
		for _, f := range findings {
			fmt.Fprintf(sb, "- **%s `%s` %s**", f.Severity, f.ID, f.Title)
			if f.Detail != "" {
				fmt.Fprintf(sb, "  \n  %s", f.Detail)
			}
			if f.Recommendation != "" {
				fmt.Fprintf(sb, "  \n  *Recommendation:* %s", f.Recommendation)
			}
			sb.WriteString("\n")
		}
		sb.WriteString("\n")
	}
}

func renderPolicyMatrix(sb *strings.Builder, r *Report) {
	sb.WriteString("## Policy matrix\n\n")
	sb.WriteString("Each policy is read at the enterprise level first. When the enterprise does not enforce it, the organization level values are shown.\n\n")
	if len(r.Policies) == 0 {
		sb.WriteString("No policies were evaluated.\n\n")
		return
	}
	var rows [][]string
	for _, p := range r.Policies {
		rows = append(rows, []string{string(p.Domain), p.Policy, p.Enterprise, yesNo(p.Enforced), p.Orgs, p.Status})
	}
	mdTable(sb, []string{"Area", "Policy", "Enterprise value", "Enforced by enterprise", "Organizations", "Status"}, rows)
}

func renderInventory(sb *strings.Builder, r *Report) {
	sb.WriteString("## Inventory\n\n")
	if len(r.Inventory) == 0 {
		sb.WriteString("No inventory data was collected.\n\n")
		return
	}
	var rows [][]string
	for _, i := range r.Inventory {
		rows = append(rows, []string{string(i.Domain), i.Name, i.Scope, fmt.Sprint(i.Count), i.Detail})
	}
	mdTable(sb, []string{"Area", "Item", "Scope", "Count", "Detail"}, rows)
}

func renderOptional(sb *strings.Builder, r *Report) {
	sb.WriteString("## Optional monitoring and security settings\n\n")
	sb.WriteString("These opt-in settings were read through the API. 🟢 Enabled · 🟡 Not configured or partially enabled · ⚪ Not evaluated. ")
	sb.WriteString("Settings that no API exposes are listed under [Requires manual review](#requires-manual-review) instead.\n\n")
	if len(r.Optional) == 0 {
		sb.WriteString("No optional settings could be read.\n\n")
		return
	}
	var rows [][]string
	for _, o := range r.Optional {
		rows = append(rows, []string{o.Name, mdStatus(o.Status), o.Detail})
	}
	mdTable(sb, []string{"Setting", "Status", "Detail"}, rows)
}

func mdStatus(status string) string {
	switch optionalTone(status) {
	case toneGood:
		return "🟢 " + status
	case toneWarn:
		return "🟡 " + status
	case toneUnknown:
		return "⚪ " + status
	}
	return status
}

// linkHint explains a ManualCheck link that is not the exact settings page.
func (m ManualCheck) linkHint() string {
	switch m.LinkType {
	case linkOverview:
		return "enterprise overview; follow the path in Where"
	case linkConsole:
		return "Management Console"
	case linkAPI:
		return "GitHub meta API"
	case linkExternal:
		return "outside GitHub, no link"
	}
	return ""
}

func mdManualLink(m ManualCheck) string {
	if m.URL == "" {
		return "None (outside GitHub)"
	}
	link := fmt.Sprintf("[%s](%s)", m.URL, m.URL)
	if hint := m.linkHint(); hint != "" {
		link += " (" + hint + ")"
	}
	return link
}

func renderManualReview(sb *strings.Builder, r *Report) {
	sb.WriteString("## Requires manual review\n\n")
	if len(r.ManualReview) == 0 {
		sb.WriteString("No settings needed a manual check.\n\n")
		return
	}
	sb.WriteString("No REST or GraphQL API exposes these settings, so this review cannot read them and never guesses their state. Confirm each one on the linked page.\n\n")
	for _, m := range r.ManualReview {
		fmt.Fprintf(sb, "- [ ] **%s**  \n", m.Control)
		if m.Reason != "" {
			fmt.Fprintf(sb, "  *Why:* %s  \n", m.Reason)
		}
		fmt.Fprintf(sb, "  *Where:* %s  \n  *Link:* %s  \n  *Review:* %s\n", m.Where, mdManualLink(m), m.Review)
	}
	sb.WriteString("\n")
}

func renderRulesets(sb *strings.Builder, r *Report) {
	sb.WriteString("## Rulesets and repository coverage\n\n")
	if len(r.Rulesets.Rulesets) == 0 {
		sb.WriteString("No enterprise or organization rulesets were returned.\n\n")
	} else {
		var rows [][]string
		for _, rs := range r.Rulesets.Rulesets {
			rows = append(rows, []string{rs.Level, rs.Owner, rs.Name, rs.Target, rs.Enforcement, fmt.Sprint(len(rs.Rules)), fmt.Sprint(rs.BypassActors), rs.Targeting})
		}
		mdTable(sb, []string{"Level", "Owner", "Ruleset", "Target", "Enforcement", "Rules", "Bypass actors", "Targeting"}, rows)
	}
	if len(r.Rulesets.Coverage) == 0 {
		return
	}
	sb.WriteString("### Repository targeting by enforced rulesets\n\n")
	sb.WriteString("Counts use non-archived repositories only. Targeting uses repository names, default branch names and custom property values; repository settings are never inspected. ")
	sb.WriteString("Default branch coverage is counted only when the ruleset's ref conditions prove it (`~DEFAULT_BRANCH`, `~ALL` without exclusions, or patterns that match the repository's actual default branch). ")
	sb.WriteString("\"Unknown\" means a condition could not be decided and is not treated as a gap.\n\n")
	var rows [][]string
	for _, c := range r.Rulesets.Coverage {
		var targets []string
		for _, t := range c.Targets {
			text := fmt.Sprintf("%s %s: %d ruleset(s), %d repos", t.Source, strings.ToLower(t.Target), t.Rulesets, t.Targeted)
			if t.Unknown > 0 {
				text += fmt.Sprintf(" (+%d unknown)", t.Unknown)
			}
			targets = append(targets, text)
		}
		uncovered := "n/a"
		if c.confirmedGap() {
			uncovered = fmt.Sprint(c.DefaultBranchUncovered)
		}
		rows = append(rows, []string{
			c.Org, fmt.Sprint(c.Evaluated), fmt.Sprint(c.Archived), fmt.Sprint(c.DefaultBranchProven),
			fmt.Sprint(c.DefaultBranchUnknown), uncovered, yesNo(c.Complete), strings.Join(targets, "<br>"),
		})
	}
	mdTable(sb, []string{"Organization", "Repos evaluated", "Archived (excluded)", "Default branch proven", "Unknown", "Confirmed uncovered", "Complete", "Targeting by source and type"}, rows)
	for _, c := range r.Rulesets.Coverage {
		if len(c.Notes) > 0 {
			fmt.Fprintf(sb, "- **%s:** %s\n", c.Org, strings.Join(c.Notes, "; "))
		}
	}
	sb.WriteString("\n")
}

func renderScorecards(sb *strings.Builder, r *Report) {
	if len(r.Organizations) == 0 {
		return
	}
	sb.WriteString("## Organization scorecards\n\n")
	var rows [][]string
	for _, o := range r.Organizations {
		coverage := "unknown"
		if o.CoverageKnown {
			coverage = fmt.Sprintf("%.0f%%", o.DefaultBranchPct)
		}
		rows = append(rows, []string{
			o.Org, fmt.Sprint(o.Members), fmt.Sprint(o.Owners), fmt.Sprint(o.OutsideCollabs), fmt.Sprint(o.Repositories),
			fmt.Sprintf("%d (%d risky)", o.Installations, o.RiskyInstalls), fmt.Sprint(o.FineGrainedPATs),
			fmt.Sprint(o.SelfHostedRunners), fmt.Sprint(o.Webhooks), coverage,
			fmt.Sprintf("%d / %d / %d", o.Findings["Critical"], o.Findings["High"], o.Findings["Medium"]),
		})
	}
	mdTable(sb, []string{"Organization", "Members", "Owners", "Outside collaborators", "Repositories", "App installations (org level)", "Fine-grained PATs", "Self-hosted runners", "Webhooks", "Default branch ruleset coverage", "Critical / High / Medium"}, rows)
}

func renderNotEvaluated(sb *strings.Builder, r *Report) {
	sb.WriteString("## Checks that could not be evaluated\n\n")
	if len(r.NotEvaluated) == 0 {
		sb.WriteString("Every check ran.\n\n")
		return
	}
	sb.WriteString("These are unknowns, not findings. Grant the missing permission and run the review again, or verify the setting manually.\n\n")
	var rows [][]string
	for _, n := range r.NotEvaluated {
		scope := n.Scope
		if n.OrgCount > 0 {
			scope = fmt.Sprintf("%d organization(s): %s", n.OrgCount, joinLimited(n.Orgs, 6))
		}
		rows = append(rows, []string{n.Check, scope, n.Reason})
	}
	mdTable(sb, []string{"Check", "Scope", "Reason"}, rows)
}

// accessUsedText describes the token access the review uses (Appendix B).
const accessUsedText = "The review only reads data (GraphQL queries and REST GET requests). Typical token scopes: read:enterprise (enterprise GraphQL), admin:enterprise (enterprise Actions policies), manage_runners:enterprise, read:audit_log (audit log streams), scim:enterprise, read:org, admin:org (organization rulesets, IP allow lists), manage_runners:org, admin:org_hook, and read:network_configurations. The authenticated user must be an enterprise owner for enterprise settings."

const appendixIntro = "Controls below have no REST or GraphQL API (or no documented one), so they cannot be assessed automatically. Items already listed under Requires manual review are not repeated here."

func checklistByDomain(items []ManualCheck, domain Domain) []ManualCheck {
	var out []ManualCheck
	for _, item := range items {
		if item.Domain == domain {
			out = append(out, item)
		}
	}
	return out
}

func renderAppendix(sb *strings.Builder, r *Report) {
	sb.WriteString("## Appendix A: manual review checklist\n\n")
	sb.WriteString(strings.Replace(appendixIntro, "Requires manual review", "[Requires manual review](#requires-manual-review)", 1) + "\n\n")
	for _, domain := range allDomains {
		items := checklistByDomain(r.Checklist, domain)
		if len(items) == 0 {
			continue
		}
		fmt.Fprintf(sb, "### %s\n\n", domain)
		for _, item := range items {
			fmt.Fprintf(sb, "- [ ] **%s** (%s)  \n", item.Control, item.AppliesTo)
			if item.Reason != "" {
				fmt.Fprintf(sb, "  *Why:* %s  \n", item.Reason)
			}
			fmt.Fprintf(sb, "  *Where:* %s  \n  *Link:* %s  \n  *Review:* %s\n", item.Where, mdManualLink(item), item.Review)
		}
		sb.WriteString("\n")
	}
	sb.WriteString("## Appendix B: access used\n\n")
	sb.WriteString(accessUsedText + "\n\n")
	if len(r.Metadata.TokenScopes) > 0 {
		fmt.Fprintf(sb, "Scopes reported for the token used: %s.\n", strings.Join(r.Metadata.TokenScopes, ", "))
	}
}

// -----------------------------------------------------------------------------
// Terminal summary (pterm)
// -----------------------------------------------------------------------------

func severityColor(sev Severity) pterm.Color {
	switch sev {
	case severityCritical:
		return pterm.FgLightMagenta
	case severityHigh:
		return pterm.FgRed
	case severityMedium:
		return pterm.FgYellow
	case severityLow:
		return pterm.FgCyan
	}
	return pterm.FgGray
}

func colorSeverity(sev Severity) string { return severityColor(sev).Sprint(sev.String()) }

func colorStatus(status string) string {
	switch optionalTone(status) {
	case toneGood:
		return pterm.FgGreen.Sprint(status)
	case toneWarn:
		return pterm.FgYellow.Sprint(status)
	case toneUnknown:
		return pterm.FgGray.Sprint(status)
	}
	return status
}

// PrintTerminalSummary shows the most important results in the terminal.
func PrintTerminalSummary(r *Report, maxFindings int) error {
	pterm.DefaultSection.Printf("Policy review of %s (%s)", r.Metadata.Enterprise, deploymentSummary(r.Metadata.Deployment))
	var counts [][]string
	for _, sev := range severityOrder {
		counts = append(counts, []string{colorSeverity(sev), fmt.Sprint(r.Summary.Counts[sev.String()])})
	}
	if err := RenderTable([]string{"Severity", "Findings"}, counts); err != nil {
		return fmt.Errorf("rendering the severity summary: %w", err)
	}

	var rows [][]string
	for _, f := range r.Findings {
		if f.Severity < severityMedium {
			continue
		}
		if len(rows) >= maxFindings {
			break
		}
		rows = append(rows, []string{colorSeverity(f.Severity), truncate(string(f.Domain), 28), truncate(f.Scope, 32), truncate(f.Title, 90)})
	}
	if len(rows) > 0 {
		pterm.DefaultSection.Println("Top findings")
		if err := RenderTable([]string{"Severity", "Area", "Scope", "Finding"}, rows); err != nil {
			return fmt.Errorf("rendering the findings: %w", err)
		}
	} else {
		PrintSuccess("No Medium or higher findings were raised from the data that could be read.")
	}

	var optional [][]string
	for _, o := range r.Optional {
		optional = append(optional, []string{o.Name, colorStatus(o.Status)})
	}
	if len(optional) > 0 {
		pterm.DefaultSection.Println("Optional settings")
		if err := RenderTable([]string{"Setting", "Status"}, optional); err != nil {
			return fmt.Errorf("rendering the optional settings: %w", err)
		}
	}

	var manual [][]string
	for _, m := range r.ManualReview {
		link := m.URL
		if link == "" {
			link = "Outside GitHub: " + m.Where
		}
		manual = append(manual, []string{truncate(m.Control, 60), link})
	}
	if len(manual) > 0 {
		pterm.DefaultSection.Println("Requires manual review")
		if err := RenderTable([]string{"Setting", "Confirm at"}, manual); err != nil {
			return fmt.Errorf("rendering the manual review list: %w", err)
		}
	}
	if n := len(r.Checklist); n > 0 {
		PrintInfo("%d more control(s) to review by hand are listed in Appendix A of the report.", n)
	}

	if len(r.NotEvaluated) > 0 {
		PrintWarning("%d check(s) could not be evaluated (missing scopes, roles or unsupported on this deployment); see the report.", len(r.NotEvaluated))
	}
	for _, note := range r.Metadata.Notes {
		PrintWarning("%s", note)
	}
	return nil
}
