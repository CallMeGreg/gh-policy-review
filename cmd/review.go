package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/pterm/pterm"
)

// reviewOptions are the user supplied inputs of one run.
type reviewOptions struct {
	Enterprise     string
	Hostname       string
	Output         string
	Format         string
	FormatExplicit bool // --format was given on the command line
	JSONOutput     string
	Orgs           []string
	MaxOrgs        int
	EnterpriseOnly bool
	Concurrency    int
	FailOn         string
	Deployment     string
}

func toolVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}

// Report formats.
const (
	formatPDF      = "pdf"
	formatMarkdown = "markdown"
	formatJSON     = "json"
)

func parseFormat(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "pdf":
		return formatPDF, nil
	case "markdown", "md":
		return formatMarkdown, nil
	case "json":
		return formatJSON, nil
	}
	return "", fmt.Errorf("invalid --format %q: use pdf, markdown or json", value)
}

func formatExtension(format string) string {
	if format == formatMarkdown {
		return "md"
	}
	return format
}

func formatFromPath(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".pdf":
		return formatPDF
	case ".md", ".markdown":
		return formatMarkdown
	case ".json":
		return formatJSON
	}
	return ""
}

// resolveFormat picks the report format. Without --format, a .pdf, .md or
// .json --output file decides and PDF is the default. An explicit --format
// must not contradict such an extension.
func resolveFormat(value string, explicit bool, output string) (string, error) {
	fromPath := formatFromPath(output)
	if !explicit && fromPath != "" {
		return fromPath, nil
	}
	if !explicit && strings.TrimSpace(value) == "" {
		return formatPDF, nil
	}
	format, err := parseFormat(value)
	if err != nil {
		return "", err
	}
	if explicit && fromPath != "" && fromPath != format {
		return "", fmt.Errorf("--format %s does not match the --output file %q: use a .%s file name or leave out --format", value, output, formatExtension(format))
	}
	return format, nil
}

func defaultOutputPath(enterprise string, now time.Time, format string) string {
	return fmt.Sprintf("policy-review-%s-%s.%s", enterprise, now.Format("2006-01-02"), formatExtension(format))
}

// renderReport encodes the report in one of the report formats.
func renderReport(r *Report, format string) ([]byte, error) {
	switch format {
	case formatPDF:
		return RenderPDF(r)
	case formatJSON:
		return RenderJSON(r)
	}
	return []byte(RenderMarkdown(r)), nil
}

func formatLabel(format string) string {
	switch format {
	case formatPDF:
		return "PDF"
	case formatJSON:
		return "JSON"
	}
	return "Markdown"
}

func samePath(a, b string) bool {
	absA, errA := filepath.Abs(a)
	absB, errB := filepath.Abs(b)
	if errA != nil || errB != nil {
		return filepath.Clean(a) == filepath.Clean(b)
	}
	if absA == absB {
		return true
	}
	infoA, errA := os.Stat(a)
	infoB, errB := os.Stat(b)
	if errA == nil && errB == nil {
		return os.SameFile(infoA, infoB)
	}
	// The files may not exist yet, but their parent directories can be aliases.
	if filepath.Base(absA) != filepath.Base(absB) {
		return false
	}
	dirA, errA := os.Stat(filepath.Dir(absA))
	dirB, errB := os.Stat(filepath.Dir(absB))
	return errA == nil && errB == nil && os.SameFile(dirA, dirB)
}

func jsonSidecar(format, output, path string) (bool, error) {
	if path == "" {
		return false, nil
	}
	if !samePath(output, path) {
		return true, nil
	}
	if format == formatJSON {
		return false, nil
	}
	return false, fmt.Errorf("--json and --output must use different paths: the JSON copy would overwrite the %s report at %q", formatLabel(format), output)
}

// runReview collects, evaluates and reports. Errors are returned to Root.
func runReview(opts reviewOptions) error {
	if strings.TrimSpace(opts.Enterprise) == "" {
		return fmt.Errorf("--enterprise is required")
	}
	host, err := NormalizeHostname(opts.Hostname)
	if err != nil {
		return err
	}
	if opts.Concurrency < 1 {
		return fmt.Errorf("--concurrency must be at least 1, got %d", opts.Concurrency)
	}
	var failOn Severity
	if opts.FailOn != "" {
		if failOn, err = ParseSeverity(opts.FailOn); err != nil {
			return fmt.Errorf("invalid --fail-on: %w", err)
		}
	}
	override, err := parseDeploymentOverride(opts.Deployment)
	if err != nil {
		return err
	}
	format, err := resolveFormat(opts.Format, opts.FormatExplicit, opts.Output)
	if err != nil {
		return err
	}

	now := time.Now()
	output := opts.Output
	if output == "" {
		output = defaultOutputPath(opts.Enterprise, now, format)
	}
	if _, err := jsonSidecar(format, output, opts.JSONOutput); err != nil {
		return err
	}

	client, err := NewClient(host)
	if err != nil {
		return err
	}
	deployment := detectDeployment(client, host, opts.Enterprise, override)
	PrintInfo("Reviewing enterprise %q on %s: %s", opts.Enterprise, host, deploymentSummary(deployment))
	scopes, scopesKnown := client.TokenScopes()
	if scopesKnown {
		if missing := missingScopes(scopes, deployment); len(missing) > 0 {
			PrintWarning("The token may be missing scopes (%s); related checks will be reported as not evaluated. Add them with: gh auth refresh -h %s -s %s",
				strings.Join(missing, ", "), host, strings.Join(missing, ","))
		}
	}

	collect := collectOptions{
		Enterprise: opts.Enterprise, Hostname: host, OrgFilter: opts.Orgs, MaxOrgs: opts.MaxOrgs,
		EnterpriseOnly: opts.EnterpriseOnly, Concurrency: opts.Concurrency, Deployment: deployment,
	}

	spinner, _ := StartSpinner("Reading enterprise level settings")
	ent, err := collectEnterprise(client, collect)
	if err != nil {
		if spinner != nil {
			_ = spinner.Stop()
		}
		return err
	}
	if spinner != nil {
		spinner.Success("Read enterprise level settings")
	}

	var orgs []*orgData
	if !opts.EnterpriseOnly {
		all, err := ListEnterpriseOrganizations(client, opts.Enterprise)
		if err != nil {
			return err
		}
		selected := selectOrganizations(all, collect)
		warnMissingOrgs(opts.Orgs, selected)
		if len(selected) == 0 {
			PrintWarning("No organizations were selected for review.")
		} else {
			if estimate := len(selected) * requestsPerOrg; estimate > 4000 {
				PrintWarning("About %d API requests are needed for %d organizations; this may exceed the hourly rate limit and pause while waiting. Use --max-orgs or --orgs to review fewer.", estimate, len(selected))
			}
			orgs = reviewOrganizations(client, collect, ent, selected)
		}
	}

	report := Evaluate(deployment, collect, ent, orgs, now, toolVersion())
	if scopesKnown {
		report.Metadata.TokenScopes = scopes
	}
	report.Metadata.Host = host
	if !deployment.EMUKnown && deployment.isCloud() && !deployment.managedUsers() {
		report.Metadata.Notes = append(report.Metadata.Notes,
			"Enterprise Managed Users could not be detected; the review assumed standard identities. Re-run with --deployment ghec-emu if the enterprise uses managed users.")
	}

	data, err := renderReport(report, format)
	if err != nil {
		return err
	}
	if err := WriteReportFile(output, data); err != nil {
		return err
	}
	// Creating the report can make a previously dangling symlink resolve to it.
	sidecar, err := jsonSidecar(format, output, opts.JSONOutput)
	if err != nil {
		return err
	}
	if sidecar {
		data, err := RenderJSON(report)
		if err != nil {
			return err
		}
		if err := WriteReportFile(opts.JSONOutput, data); err != nil {
			return err
		}
	}

	if err := PrintTerminalSummary(report, 15); err != nil {
		return err
	}
	PrintSuccess("%s report written to %s", formatLabel(format), output)
	if sidecar {
		PrintSuccess("JSON written to %s", opts.JSONOutput)
	}
	if failOn > severityNone {
		if n := report.countAtOrAbove(failOn); n > 0 {
			return fmt.Errorf("%d finding(s) at or above %s severity (--fail-on %s)", n, failOn, strings.ToLower(failOn.String()))
		}
	}
	return nil
}

// requestsPerOrg is a rough number of API requests used per organization.
const requestsPerOrg = 30

func warnMissingOrgs(requested []string, selected []Organization) {
	if len(requested) == 0 {
		return
	}
	found := map[string]bool{}
	for _, org := range selected {
		found[strings.ToLower(org.Login)] = true
	}
	var missing []string
	for _, login := range requested {
		if !found[strings.ToLower(strings.TrimSpace(login))] {
			missing = append(missing, login)
		}
	}
	if len(missing) > 0 {
		PrintWarning("These organizations are not in the enterprise and were skipped: %s", strings.Join(missing, ", "))
	}
}

func reviewOrganizations(c Client, opts collectOptions, ent *enterpriseData, selected []Organization) []*orgData {
	bar, err := pterm.DefaultProgressbar.WithTotal(len(selected)).WithTitle("Reviewing organizations").Start()
	var mu sync.Mutex
	tick := func(login string) {
		mu.Lock()
		defer mu.Unlock()
		if err == nil && bar != nil {
			bar.UpdateTitle("Reviewed " + login)
			bar.Increment()
		}
	}
	orgs := collectOrganizations(c, opts, ent, selected, tick)
	if err == nil && bar != nil {
		_, _ = bar.Stop()
	}
	return orgs
}

// -----------------------------------------------------------------------------
// Deployment detection
// -----------------------------------------------------------------------------

func parseDeploymentOverride(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "auto":
		return "", nil
	case kindGHEC, kindGHECEMU, kindGHECDR, kindGHES:
		return strings.ToLower(strings.TrimSpace(value)), nil
	}
	return "", fmt.Errorf("invalid --deployment %q: use auto, %s, %s, %s or %s", value, kindGHEC, kindGHECEMU, kindGHECDR, kindGHES)
}

func deploymentLabel(kind string) string {
	switch kind {
	case kindGHEC:
		return "GitHub Enterprise Cloud"
	case kindGHECEMU:
		return "GitHub Enterprise Cloud with Enterprise Managed Users"
	case kindGHECDR:
		return "GitHub Enterprise Cloud with data residency"
	}
	return "GitHub Enterprise Server"
}

// detectDeployment works out which GitHub flavour a host is.
//
//   - *.ghe.com hosts are GitHub Enterprise Cloud with data residency, which
//     always uses managed users.
//   - github.com is GitHub Enterprise Cloud. Managed users are recognised by the
//     underscore in managed usernames (personal usernames cannot contain one) or
//     by an OIDC identity provider.
//   - Any other host is GitHub Enterprise Server.
func detectDeployment(c Client, host, enterprise, override string) Deployment {
	d := Deployment{Host: host}
	switch {
	case override != "":
		d.Kind = override
		d.Evidence = "set with --deployment"
	case strings.HasSuffix(host, ".ghe.com"):
		d.Kind = kindGHECDR
		d.Evidence = "host is a ghe.com tenant"
	case host == "github.com":
		d.Kind = kindGHEC
	default:
		d.Kind = kindGHES
		d.Evidence = "host is not github.com or ghe.com"
	}

	switch d.Kind {
	case kindGHECDR, kindGHECEMU:
		d.EMU, d.EMUKnown = true, true
	case kindGHES:
		d.EMUKnown = true
		if meta := restGet[metaInfo](c, "meta"); meta.ok() {
			d.Version = meta.Value.InstalledVersion
		}
	case kindGHEC:
		if override == "" {
			detectEMU(c, enterprise, &d)
		} else {
			d.EMUKnown = true
		}
	}
	d.Label = deploymentLabel(d.Kind)
	return d
}

func detectEMU(c Client, enterprise string, d *Deployment) {
	frags := runFragments(c, enterpriseOwner, map[string]interface{}{"slug": enterprise}, []fragment{
		{"owners", "admins(role: OWNER, first: 20) { nodes { login } }"},
		{"oidc", "oidcProvider { providerType }"},
	})
	owners := decodeFragment[totalNodes[loginNode]](frags, "owners")
	oidc := decodeFragment[*oidcProvider](frags, "oidc")
	switch {
	case oidc.ok() && oidc.Value != nil:
		setEMU(d, true, "an OIDC identity provider is configured")
	case owners.ok() && anyManagedLogin(owners.Value.Nodes):
		setEMU(d, true, "enterprise owners use managed usernames (login_shortcode)")
	case owners.ok() && len(owners.Value.Nodes) > 0:
		setEMU(d, false, "enterprise owners use standard usernames")
	}
}

func setEMU(d *Deployment, emu bool, evidence string) {
	d.EMU, d.EMUKnown, d.Evidence = emu, true, evidence
	if emu {
		d.Kind = kindGHECEMU
	}
}

// anyManagedLogin reports whether a login has the managed-user underscore.
func anyManagedLogin(nodes []loginNode) bool {
	for _, n := range nodes {
		if strings.Contains(n.Login, "_") {
			return true
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// Token scopes
// -----------------------------------------------------------------------------

// scopeNeed is a token scope the review can use.
type scopeNeed struct {
	Scope string
	When  func(Deployment) bool
}

var scopeNeeds = []scopeNeed{
	{Scope: "admin:enterprise"},
	{Scope: "admin:org"},
	{Scope: "read:audit_log"},
	{Scope: "scim:enterprise", When: func(d Deployment) bool { return d.EMU }},
}

// missingScopes lists recommended scopes the token does not have.
func missingScopes(have []string, d Deployment) []string {
	set := map[string]bool{}
	for _, s := range have {
		set[s] = true
	}
	var missing []string
	for _, need := range scopeNeeds {
		if need.When != nil && !need.When(d) {
			continue
		}
		if !set[need.Scope] {
			missing = append(missing, need.Scope)
		}
	}
	return missing
}
