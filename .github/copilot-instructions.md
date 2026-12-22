# General guidelines

- Use Go and the [cobra](https://github.com/spf13/cobra) library for command-line applications.
- Use [pterm](https://github.com/pterm/pterm) for all terminal output.
- Use [go-gh](https://github.com/cli/go-gh) for all GitHub API calls.
- Use [vhs](https://github.com/charmbracelet/vhs) to record demos.
- Keep reusable code in the `cmd/common.go` file.
- Always describe changes in a detailed plan before making them.
- Update the README file with any new features or changes.

# Naming conventions

- Use PascalCase for exported identifiers, interfaces, and type aliases.
- Use camelCase for unexported variables, functions, and methods.
- Use ALL_CAPS only for exported constants that represent fixed values.

# Error handling

- Return errors up the call stack and render them once at the top level (see `Root` in `cmd/root.go`).
- Always include contextual information in error messages.
- Use pterm for user-facing output instead of `fmt.Print*` or the `log` package.

# API preference

- Use [go-gh](https://github.com/cli/go-gh) for every GitHub API call.
- Always prefer the GraphQL API over the REST API when both expose the same data.
- When listing the organizations in an enterprise, always use the GraphQL API.
- Pass the `--hostname` value into the client so commands work against GitHub.com and GitHub Enterprise Server.
- If there is no confirmed API endpoint in the GitHub documentation, ask for one. Do NOT assume an endpoint.

# Development

```sh
go build ./...
go vet ./...
go test ./...
```

- Tests use synthetic fixtures only (`fakeClient`, `baseEnterprise()`, `baseOrg()` and `fakeEnterprise` in the `cmd/*_test.go` files). They never contact GitHub, and tests must never run against a real enterprise.
- Keep the README user-facing, in this order: overview, prerequisites, installation, usage, what is reviewed. Developer notes belong in this file.
- All three report formats (PDF, Markdown, JSON) and the terminal summary render the same `Report`, so a new section or field must be added to each of them.
- The PDF uses `codeberg.org/go-pdf/fpdf` with the embedded Go fonts from `golang.org/x/image/font/gofont`. It needs no cgo or system fonts, so it builds for every platform the release publishes. The fonts have no emoji; `pdfSafe` replaces unsupported characters.

## Project structure

```
.
├── main.go                    # Entry point; calls cmd.Root()
├── cmd/
│   ├── root.go                # Cobra root command and flags
│   ├── common.go              # go-gh client, retries, REST paging, GraphQL fragments, pterm helpers
│   ├── review.go              # Orchestration, report formats, deployment detection, token scope checks
│   ├── collect_enterprise.go  # Reads enterprise settings (GraphQL ownerInfo + REST)
│   ├── collect_org.go         # Reads organization settings
│   ├── policies.go            # Enterprise policy table with per-organization fallbacks
│   ├── rulesets.go            # Ruleset targeting and tri-state coverage
│   ├── evaluate*.go           # Turns collected data into findings, inventory and rows
│   ├── appendix.go            # Manual review registry (IDs, reasons, settings links)
│   ├── model.go               # Report data model
│   ├── report.go              # Markdown, JSON and terminal output
│   ├── report_pdf.go          # PDF output
│   └── *_test.go              # Unit tests with fake API data
├── demo/demo.tape             # VHS script
├── .github/workflows/         # Release and dependency review
└── go.mod
```

## API usage

- Every GitHub API call goes through [cli/go-gh](https://github.com/cli/go-gh) and receives the `--hostname`, so the tool works on GitHub.com, `*.ghe.com` and GHES.
- GraphQL is preferred wherever it exposes the data: enterprise policies (`enterprise.ownerInfo`), the organizations of an enterprise, their `*SettingOrganizations` per-organization breakdowns, rulesets and repository lists. REST is used where GraphQL has no equivalent (Actions, runners, installations, tokens, audit log streams, license compliance policy, OIDC).
- Nothing is assumed: an endpoint that is not documented for a deployment is skipped, and a control without any API is a manual check in `cmd/appendix.go`.
- Manual checks link to `https://<host>/enterprises/<escaped slug>/settings/<path>` only for verified routes (`security`, `apps`, `policies/package_firewall`, `actions/oidc-configuration`, `audit-log/event_settings`). Unverified pages link to the enterprise overview with the navigation written in `Where`; GHES appliance checks link to the Management Console (`/setup`); checks outside GitHub have no link. Evaluators raise a check with `b.manual(id, reason)`, which moves it from Appendix A to *Requires manual review*.

## Recording demos

[`demo/demo.tape`](../demo/demo.tape) is a [VHS](https://github.com/charmbracelet/vhs) script. Replace the enterprise slug and run `vhs demo/demo.tape` to record `demo/demo.gif`. Never commit a recording of a real enterprise.

## Releasing

Releases are automated by [`.github/workflows/release.yml`](workflows/release.yml):

1. Open a PR and check a box in the **Release Type** section of the PR description (Major / Minor / Patch).
2. When the PR merges to `main` (changes to Markdown files alone do not release), the workflow computes the next version, tags it and runs [`cli/gh-extension-precompile`](https://github.com/cli/gh-extension-precompile) with that tag to publish cross-platform binaries.
3. Dependabot PRs default to a patch release; a push without a PR is a patch release.
4. Build provenance attestations are only requested for **public** repositories, because GitHub does not support them for private user-owned repositories.
