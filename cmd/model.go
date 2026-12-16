package cmd

import (
	"fmt"
	"strings"
	"time"
)

// Severity ranks how concerning a finding is. The zero value means "no finding".
type Severity int

const (
	severityNone Severity = iota
	severityInfo
	severityLow
	severityMedium
	severityHigh
	severityCritical
)

var severityNames = map[Severity]string{
	severityNone:     "None",
	severityInfo:     "Info",
	severityLow:      "Low",
	severityMedium:   "Medium",
	severityHigh:     "High",
	severityCritical: "Critical",
}

// String returns the display name of the severity.
func (s Severity) String() string { return severityNames[s] }

// MarshalText renders the severity as its name in JSON output.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// ParseSeverity converts a user supplied name such as "high" into a Severity.
func ParseSeverity(name string) (Severity, error) {
	for severity, label := range severityNames {
		if severity != severityNone && strings.EqualFold(label, strings.TrimSpace(name)) {
			return severity, nil
		}
	}
	return severityNone, fmt.Errorf("unknown severity %q: use critical, high, medium, low or info", name)
}

// Domain groups findings into the review areas.
type Domain string

const (
	domainIdentity   Domain = "Identity & access governance"
	domainPolicy     Domain = "Enterprise & organization policies and controls"
	domainCICD       Domain = "CI/CD & Actions security"
	domainNetwork    Domain = "Runner & network architecture"
	domainMonitoring Domain = "Monitoring & auditability"
)

var allDomains = []Domain{domainIdentity, domainPolicy, domainCICD, domainNetwork, domainMonitoring}

// Deployment describes the GitHub flavour being reviewed.
type Deployment struct {
	Kind     string `json:"kind"` // ghec, ghec-emu, ghec-dr or ghes
	Label    string `json:"label"`
	Host     string `json:"host"`
	Version  string `json:"version,omitempty"` // GHES version
	EMU      bool   `json:"emu"`               // Enterprise Managed Users
	EMUKnown bool   `json:"emuKnown"`
	Evidence string `json:"evidence,omitempty"`
}

const (
	kindGHEC    = "ghec"
	kindGHECEMU = "ghec-emu"
	kindGHECDR  = "ghec-dr"
	kindGHES    = "ghes"
)

func (d Deployment) isGHES() bool  { return d.Kind == kindGHES }
func (d Deployment) isCloud() bool { return !d.isGHES() }

// managedUsers reports whether identities come from an IdP (EMU or data residency).
func (d Deployment) managedUsers() bool { return d.EMU }

// Finding is a concerning gap, excessive permission or misconfiguration.
type Finding struct {
	ID             string   `json:"id"`
	Domain         Domain   `json:"domain"`
	Severity       Severity `json:"severity"`
	Scope          string   `json:"scope"`
	Title          string   `json:"title"`
	Detail         string   `json:"detail,omitempty"`
	Recommendation string   `json:"recommendation,omitempty"`
	Orgs           []string `json:"organizations,omitempty"`
	OrgCount       int      `json:"organizationCount,omitempty"`
}

// InventoryItem is a count of something found, such as apps or runners.
type InventoryItem struct {
	Domain Domain `json:"domain"`
	Name   string `json:"name"`
	Scope  string `json:"scope"`
	Count  int    `json:"count"`
	Detail string `json:"detail,omitempty"`
}

// PolicyRow shows one policy at the enterprise level and how orgs differ.
type PolicyRow struct {
	Domain     Domain `json:"domain"`
	Policy     string `json:"policy"`
	Enterprise string `json:"enterprise"`
	Enforced   bool   `json:"enforcedByEnterprise"`
	Orgs       string `json:"organizations,omitempty"`
	Status     string `json:"status"` // OK, Review, Gap, N/A or Not evaluated
}

// OptionalSetting reports an opt-in control that was read through the API.
// Settings without an API are listed as ManualCheck items instead.
type OptionalSetting struct {
	Name   string `json:"name"`
	Status string `json:"status"` // Enabled, Not configured, Partially or Not evaluated
	Detail string `json:"detail,omitempty"`
}

// Optional setting statuses.
const (
	statusEnabled       = "Enabled"
	statusNotConfigured = "Not configured"
	statusPartially     = "Partially"
	statusNotEvaluated  = "Not evaluated"
)

// statusTone groups optional setting statuses for color coding.
type statusTone int

const (
	toneNeutral statusTone = iota
	toneGood               // green
	toneWarn               // yellow
	toneUnknown            // gray
)

func optionalTone(status string) statusTone {
	switch status {
	case statusEnabled:
		return toneGood
	case statusNotConfigured, statusPartially:
		return toneWarn
	case statusNotEvaluated:
		return toneUnknown
	}
	return toneNeutral
}

// NotEvaluated records a check that could not run, and why.
type NotEvaluated struct {
	Check    string   `json:"check"`
	Scope    string   `json:"scope"`
	Reason   string   `json:"reason"`
	Orgs     []string `json:"organizations,omitempty"`
	OrgCount int      `json:"organizationCount,omitempty"`
}

// Link types of a ManualCheck.
const (
	linkSettings = "settings" // the exact enterprise settings page
	linkOverview = "overview" // the enterprise overview; follow Where from there
	linkConsole  = "console"  // the GitHub Enterprise Server Management Console
	linkAPI      = "api"      // a public API endpoint
	linkExternal = "external" // outside GitHub, so there is no link
)

// ManualCheck is a control that has to be confirmed by hand because no REST or
// GraphQL API exposes it.
type ManualCheck struct {
	ID        string `json:"id"`
	Domain    Domain `json:"domain"`
	Control   string `json:"control"`
	Reason    string `json:"reason,omitempty"` // why this review could not read it
	Where     string `json:"where"`
	URL       string `json:"url,omitempty"`
	LinkType  string `json:"linkType"`
	Review    string `json:"review"`
	AppliesTo string `json:"appliesTo"`
}

// RulesetSummary describes one enterprise or organization ruleset.
type RulesetSummary struct {
	Level        string   `json:"level"` // Enterprise or Organization
	Owner        string   `json:"owner"`
	Name         string   `json:"name"`
	Target       string   `json:"target"`
	Enforcement  string   `json:"enforcement"`
	Rules        []string `json:"rules,omitempty"`
	BypassActors int      `json:"bypassActors"`
	Targeting    string   `json:"targeting"`
}

// RulesetReport groups the ruleset inventory and coverage.
type RulesetReport struct {
	Rulesets []RulesetSummary     `json:"rulesets"`
	Coverage []OrgRulesetCoverage `json:"coverage"`
}

// OrgScorecard is the per-organization summary row.
type OrgScorecard struct {
	Org               string         `json:"org"`
	Members           int            `json:"members"`
	Owners            int            `json:"owners"`
	OutsideCollabs    int            `json:"outsideCollaborators"`
	Repositories      int            `json:"repositories"`
	Installations     int            `json:"appInstallations"`
	RiskyInstalls     int            `json:"appsWithExcessivePermissions"`
	FineGrainedPATs   int            `json:"fineGrainedPATs"`
	SelfHostedRunners int            `json:"selfHostedRunners"`
	Webhooks          int            `json:"webhooks"`
	DefaultBranchPct  float64        `json:"defaultBranchCoverageProvenPercent"`
	CoverageKnown     bool           `json:"rulesetCoverageEvaluated"`
	Findings          map[string]int `json:"findingsBySeverity"`
}

// Metadata describes the run that produced the report.
type Metadata struct {
	Enterprise     string     `json:"enterprise"`
	EnterpriseName string     `json:"enterpriseName,omitempty"`
	Host           string     `json:"host"`
	Deployment     Deployment `json:"deployment"`
	GeneratedAt    time.Time  `json:"generatedAt"`
	Version        string     `json:"toolVersion"`
	OrgsTotal      int        `json:"organizationsInEnterprise"`
	OrgsReviewed   int        `json:"organizationsReviewed"`
	EnterpriseOnly bool       `json:"enterpriseOnly"`
	TokenScopes    []string   `json:"tokenScopes,omitempty"`
	Notes          []string   `json:"notes,omitempty"`
}

// Summary counts findings per severity.
type Summary struct {
	Counts map[string]int `json:"findingsBySeverity"`
	Total  int            `json:"totalFindings"`
}

// Report is the complete policy review.
type Report struct {
	Metadata      Metadata          `json:"metadata"`
	Summary       Summary           `json:"summary"`
	Findings      []Finding         `json:"findings"`
	Inventory     []InventoryItem   `json:"inventory"`
	Policies      []PolicyRow       `json:"policies"`
	Optional      []OptionalSetting `json:"optionalSettings"`
	ManualReview  []ManualCheck     `json:"manualReview"`
	Rulesets      RulesetReport     `json:"rulesets"`
	Organizations []OrgScorecard    `json:"organizationScorecards"`
	NotEvaluated  []NotEvaluated    `json:"notEvaluated"`
	Checklist     []ManualCheck     `json:"manualReviewChecklist"`
}

// countAtOrAbove returns how many findings are at least as severe as min.
func (r *Report) countAtOrAbove(min Severity) int {
	total := 0
	for _, f := range r.Findings {
		if f.Severity >= min {
			total++
		}
	}
	return total
}
