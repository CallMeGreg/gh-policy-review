package cmd

import (
	"os"

	"github.com/pterm/pterm"
	"github.com/spf13/cobra"
)

var review reviewOptions

// RootCmd is the base command: it reviews one GitHub enterprise.
var RootCmd = &cobra.Command{
	Use:   "policy-review --enterprise <slug> [flags]",
	Short: "Review enterprise and organization policies and controls of a GitHub enterprise",
	Long: `Review the policies and controls of a GitHub enterprise and write a report.

For each policy the enterprise level setting is read first. Where the enterprise
does not enforce a policy, the organization level settings are reviewed instead.
The report highlights concerning gaps and excessive permissions, counts the apps,
tokens, secrets and other objects found, shows which optional monitoring settings
are on, links each setting that no API exposes to the page where it can be
confirmed, and ends with a checklist of the remaining manual controls.

The report is a PDF by default; use --format markdown or --format json for the
other formats.

Areas covered:
  - Identity and access governance
  - Enterprise and organization policies and controls (including rulesets)
  - CI/CD and Actions security
  - Runner and network architecture
  - Monitoring and auditability

Supported deployments: GitHub Enterprise Cloud, with Enterprise Managed Users,
with data residency (*.ghe.com), and GitHub Enterprise Server.

Repository level settings and GitHub Advanced Security features are out of scope.
The review only reads data; it never changes a setting.`,
	Example: `  # GitHub Enterprise Cloud, PDF report in the current directory
  gh policy-review --enterprise my-enterprise

  # Markdown report instead of PDF
  gh policy-review -e my-enterprise --format markdown

  # GitHub Enterprise Cloud with data residency, JSON report at a chosen path
  gh policy-review -e my-enterprise -u my-tenant.ghe.com -o review.json

  # GitHub Enterprise Server, enterprise level checks only, plus a JSON copy
  gh policy-review -e my-enterprise -u github.example.com --enterprise-only --json report.json

  # Review two organizations and fail a pipeline on High or Critical findings
  gh policy-review -e my-enterprise --orgs org-a,org-b --fail-on high`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		review.FormatExplicit = cmd.Flags().Changed("format")
		return runReview(review)
	},
	// pterm renders errors below; let cobra stay quiet so they are not printed twice.
	SilenceErrors: true,
	SilenceUsage:  true,
}

func _root() error {
	RootCmd.CompletionOptions.DisableDefaultCmd = true

	flags := RootCmd.Flags()
	flags.StringVarP(&review.Enterprise, "enterprise", "e", "", "GitHub Enterprise slug (required)")
	flags.StringVarP(&review.Hostname, "hostname", "u", "github.com", "GitHub host or URL: github.com, <tenant>.ghe.com (data residency) or a GitHub Enterprise Server hostname")
	flags.StringVarP(&review.Format, "format", "f", formatPDF, "Report format: pdf, markdown or json")
	flags.StringVarP(&review.Output, "output", "o", "", "Path of the report file (default policy-review-<enterprise>-<date>.pdf, .md or .json to match --format)")
	flags.StringVar(&review.JSONOutput, "json", "", "Also write a JSON copy; use a separate path from the PDF or Markdown report")
	flags.StringSliceVar(&review.Orgs, "orgs", nil, "Review only these organizations (comma separated logins)")
	flags.IntVar(&review.MaxOrgs, "max-orgs", 0, "Review at most this many organizations (0 means all)")
	flags.BoolVar(&review.EnterpriseOnly, "enterprise-only", false, "Skip the per-organization review")
	flags.IntVar(&review.Concurrency, "concurrency", 4, "Number of organizations reviewed in parallel")
	flags.StringVar(&review.FailOn, "fail-on", "", "Exit with an error when a finding at or above this severity exists (critical, high, medium, low, info)")
	flags.StringVar(&review.Deployment, "deployment", "auto", "Force the deployment type: auto, ghec, ghec-emu, ghec-dr or ghes")
	if err := RootCmd.MarkFlagRequired("enterprise"); err != nil {
		return err
	}

	return RootCmd.Execute()
}

// Root executes the root command and reports any top-level error.
func Root() {
	if err := _root(); err != nil {
		pterm.Error.Println(err.Error())
		os.Exit(1)
	}
}
