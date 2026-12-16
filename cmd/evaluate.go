package cmd

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// aggregated groups the same finding raised by several organizations so the
// report shows one row listing every affected organization.
type aggregated struct {
	finding Finding
	details map[string]string
}

type builder struct {
	d      Deployment
	opts   collectOptions
	ent    *enterpriseData
	orgs   []*orgData
	report *Report
	now    time.Time

	aggs       map[string]*aggregated
	aggOrder   []string
	gaps       map[string]*NotEvaluated
	gapOrder   []string
	card       map[string]*OrgScorecard
	totals     map[string]*InventoryItem
	totalOrder []string
	links      siteLinks
	manualSeen map[string]bool
}

func newBuilder(d Deployment, opts collectOptions, ent *enterpriseData, orgs []*orgData) *builder {
	return &builder{
		d:          d,
		opts:       opts,
		ent:        ent,
		orgs:       orgs,
		report:     &Report{},
		aggs:       map[string]*aggregated{},
		gaps:       map[string]*NotEvaluated{},
		card:       map[string]*OrgScorecard{},
		totals:     map[string]*InventoryItem{},
		links:      siteLinks{Host: opts.Hostname, Enterprise: opts.Enterprise},
		manualSeen: map[string]bool{},
	}
}

func (b *builder) add(f Finding) {
	if f.Scope == "" {
		f.Scope = "Enterprise"
	}
	b.report.Findings = append(b.report.Findings, f)
}

// orgIssue records a finding for one organization; identical findings from many
// organizations are merged when the report is assembled.
func (b *builder) orgIssue(id string, domain Domain, sev Severity, title, recommendation, org, detail string) {
	key := id + "|" + title
	agg, ok := b.aggs[key]
	if !ok {
		agg = &aggregated{
			finding: Finding{ID: id, Domain: domain, Severity: sev, Title: title, Recommendation: recommendation},
			details: map[string]string{},
		}
		b.aggs[key] = agg
		b.aggOrder = append(b.aggOrder, key)
	}
	if sev > agg.finding.Severity {
		agg.finding.Severity = sev
	}
	agg.details[org] = detail
}

func (b *builder) inv(domain Domain, name, scope string, count int, detail string) {
	b.report.Inventory = append(b.report.Inventory, InventoryItem{Domain: domain, Name: name, Scope: scope, Count: count, Detail: detail})
}

func (b *builder) row(r PolicyRow) { b.report.Policies = append(b.report.Policies, r) }

func (b *builder) optional(name, status, detail string) {
	b.report.Optional = append(b.report.Optional, OptionalSetting{Name: name, Status: status, Detail: detail})
}

// manual lists a setting no API exposes under "Requires manual review", with a
// link to where it is confirmed. An empty reason keeps the default explanation.
func (b *builder) manual(id, reason string) {
	entry, ok := checklistEntryByID(id)
	if !ok || b.manualSeen[id] {
		return
	}
	item := entry.resolve(b.links)
	if reason != "" {
		item.Reason = reason
	}
	b.report.ManualReview = append(b.report.ManualReview, item)
	b.manualSeen[id] = true
}

// gap records a check that could not run. Failures that only mean "this does
// not apply here" are dropped.
func (b *builder) gap(check, org string, err error) {
	if err == nil || errors.Is(err, errNotApplicable) {
		return
	}
	reason := describeError(err)
	key := check + "|" + reason
	entry, ok := b.gaps[key]
	if !ok {
		entry = &NotEvaluated{Check: check, Reason: reason}
		b.gaps[key] = entry
		b.gapOrder = append(b.gapOrder, key)
	}
	if org == "" {
		entry.Scope = "Enterprise"
		return
	}
	if entry.Scope == "" {
		entry.Scope = "Organizations"
	}
	entry.Orgs = append(entry.Orgs, org)
}

// finish merges aggregated findings, sorts everything and fills the summary.
func (b *builder) finish() *Report {
	r := b.report
	for _, key := range b.aggOrder {
		agg := b.aggs[key]
		f := agg.finding
		orgs := make([]string, 0, len(agg.details))
		for org := range agg.details {
			orgs = append(orgs, org)
		}
		sort.Strings(orgs)
		f.Orgs = orgs
		f.OrgCount = len(orgs)
		f.Scope = fmt.Sprintf("%d organization(s)", len(orgs))
		if len(orgs) == 1 {
			f.Scope = "Organization " + orgs[0]
		}
		var lines []string
		for _, org := range orgs {
			if detail := agg.details[org]; detail != "" {
				lines = append(lines, org+": "+detail)
			}
		}
		if len(lines) > 0 {
			f.Detail = joinLimited(lines, 12)
		}
		r.Findings = append(r.Findings, f)
	}

	sort.SliceStable(r.Findings, func(i, j int) bool {
		if r.Findings[i].Severity != r.Findings[j].Severity {
			return r.Findings[i].Severity > r.Findings[j].Severity
		}
		return r.Findings[i].ID < r.Findings[j].ID
	})

	for _, key := range b.gapOrder {
		g := b.gaps[key]
		sort.Strings(g.Orgs)
		g.OrgCount = len(g.Orgs)
		r.NotEvaluated = append(r.NotEvaluated, *g)
	}

	r.Summary.Counts = map[string]int{}
	for _, sev := range []Severity{severityCritical, severityHigh, severityMedium, severityLow, severityInfo} {
		r.Summary.Counts[sev.String()] = 0
	}
	for _, f := range r.Findings {
		r.Summary.Counts[f.Severity.String()]++
		r.Summary.Total++
	}

	for _, org := range b.sortedScorecards() {
		for _, f := range r.Findings {
			for _, name := range f.Orgs {
				if name == org.Org {
					org.Findings[f.Severity.String()]++
				}
			}
		}
		r.Organizations = append(r.Organizations, *org)
	}
	r.Checklist = manualChecklist(b.d, b.links, b.manualSeen)
	return r
}

func (b *builder) scorecard(org string) *OrgScorecard {
	card, ok := b.card[org]
	if !ok {
		card = &OrgScorecard{Org: org, Findings: map[string]int{}}
		b.card[org] = card
	}
	return card
}

func (b *builder) sortedScorecards() []*OrgScorecard {
	cards := make([]*OrgScorecard, 0, len(b.card))
	for _, card := range b.card {
		cards = append(cards, card)
	}
	sort.Slice(cards, func(i, j int) bool { return cards[i].Org < cards[j].Org })
	return cards
}

// Evaluate turns collected data into the report. It is a pure function of its
// inputs so it can be tested with synthetic data.
func Evaluate(d Deployment, opts collectOptions, ent *enterpriseData, orgs []*orgData, generatedAt time.Time, version string) *Report {
	b := newBuilder(d, opts, ent, orgs)
	b.now = generatedAt

	b.evalEnterpriseIdentity()
	b.evalPolicies()
	b.evalEnterpriseRulesets()
	b.evalEnterpriseActions()
	b.evalEnterpriseRunners()
	b.evalEnterpriseMonitoring()
	for _, org := range orgs {
		b.evalOrg(org)
	}
	b.evalRulesetCoverage()
	b.flushTotals()

	report := b.finish()
	report.Metadata = Metadata{
		Enterprise:     opts.Enterprise,
		EnterpriseName: ent.Name,
		Host:           opts.Hostname,
		Deployment:     d,
		GeneratedAt:    generatedAt,
		Version:        version,
		OrgsTotal:      ent.OrgCount,
		OrgsReviewed:   len(orgs),
		EnterpriseOnly: opts.EnterpriseOnly,
	}
	if !ent.ViewerIsAdmin {
		report.Metadata.Notes = append(report.Metadata.Notes,
			"The authenticated user is not an enterprise owner, so many enterprise level settings could not be read.")
	}
	if opts.EnterpriseOnly {
		report.Metadata.Notes = append(report.Metadata.Notes,
			"Organization level checks were skipped (--enterprise-only); settings that are not enforced by the enterprise were not reviewed per organization.")
	} else if len(orgs) < ent.OrgCount {
		report.Metadata.Notes = append(report.Metadata.Notes,
			fmt.Sprintf("Only %d of %d organizations were reviewed (--orgs/--max-orgs).", len(orgs), ent.OrgCount))
	}
	return report
}

// orgsReviewed reports whether organization level checks ran. When they did,
// their findings carry the weight and permissive enterprise values are not
// repeated.
func (b *builder) orgsReviewed() bool { return !b.opts.EnterpriseOnly && len(b.orgs) > 0 }

func lower(s string) string { return strings.ToLower(s) }
