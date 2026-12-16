# gh-policy-review

A [GitHub CLI](https://cli.github.com) extension that reviews the **enterprise and organization level policies and controls** of a GitHub enterprise and writes a report of concerning gaps, excessive permissions, inventory counts and optional settings.

```sh
gh policy-review --enterprise my-enterprise
```

For every policy the enterprise level setting is read first. When the enterprise does **not** enforce a policy (for example `NO_POLICY` for the base repository permission), the extension reports which organizations choose a concerning value instead. It deliberately stays away from individual repository settings.

Supported deployments:

| Deployment | How it is detected |
| ---------- | ------------------ |
| GitHub Enterprise Cloud (GHEC) | `github.com` |
| GHEC with Enterprise Managed Users (EMU) | `github.com` plus an OIDC identity provider, or enterprise owners with managed usernames (`login_shortcode`). Force it with `--deployment ghec-emu`. |
| GHEC with data residency | `<tenant>.ghe.com` (always managed users) |
| GitHub Enterprise Server (GHES) | any other host; the version is read from `GET /meta` |

Checks that a deployment does not support are skipped, and settings the token cannot read are listed under *Checks that could not be evaluated* instead of failing the run.

## What is reviewed

| Area | Reviewed through the API | Appendix checklist (no API) |
| ---- | ------------------------ | --------------------------- |
| **Identity and access governance** | Enterprise and organization owner counts; outside collaborators; users with 2FA disabled; SAML identity provider (and weak SHA-1 algorithms); organizations without SAML; SCIM provisioning counts; IP allow lists (disabled, broad ranges); verified domains and notification restrictions; enterprise roles and organization roles; GitHub App installations per organization with **org-admin and repo-admin level permissions** highlighted; fine-grained PAT grants and pending requests; SSO-authorized classic PATs, SSH keys and OAuth tokens | SAML enforcement, SCIM health, MFA at the identity provider, break-glass access, PAT policy settings, OAuth app restrictions, enterprise-owned apps, SSH certificate authorities |
| **Enterprise and organization policies** | Base permission, repository creation, private forking, visibility changes, deletion and transfer, issue deletion, outside collaborator invitations, protected-branch updates, dependency insights, deploy key policy, 2FA requirement and methods, member purchases, each with the per-organization fallback; enterprise and organization rulesets (rules, targeting, bypass actors); **ruleset coverage of repositories** (see below); license compliance policy and seat usage | Package firewall, remaining repository policy options, ruleset content |
| **CI/CD and Actions security** | Allowed actions, wildcard allow lists, SHA pinning, default `GITHUB_TOKEN` permissions, Actions approving pull requests, fork pull request approval and private-fork workflow settings, organization secrets and variables counts and visibility, OIDC subject claim templates, OIDC custom repository property inclusions | OIDC issuer (write-only API) and cloud trust policies, runner image hygiene |
| **Runner and network architecture** | Enterprise and organization runner groups and runners, self-hosted runner counts, persistent versus ephemeral, offline runners, groups open to public repositories or to all organizations, GitHub-hosted larger runners and network configurations | Egress filtering, network segmentation, GitHub IP ranges in firewalls, GHES appliance network and TLS |
| **Monitoring and auditability** | Audit log streams (none, paused, partial, healthy), organization webhooks (HTTP, TLS verification disabled, no secret), security contact, license seats and the license compliance policy, GHES license expiry | **Audit log source IP disclosure, API request events and Git events** (no API), alerting and retention, GHES log forwarding and backups |

Out of scope: individual repository configuration and GitHub Advanced Security (secret scanning, code scanning, Dependabot).

### Optional settings and their limits

The report has an *Optional settings* table showing whether opt-in monitoring controls are on. Not everything can be read:

- **Audit log streaming** is read from the API (`Enabled`, `Partially`, `Not configured`).
- **Include source IP addresses** and **API request events** have no REST or GraphQL API. They are always shown as *Manual check* and are never inferred. In particular, API request events are only delivered to audit log streams, so a missing event proves nothing about the setting.
- **Package firewall** has no documented API and is a manual check.
- **OIDC issuer and cloud trust policies** are manual; the enterprise issuer endpoint is write-only.
- **License compliance policy** is read from `GET /enterprises/{enterprise}/license-compliance/policies/default` on GHEC (not available on GHES).

### How counts are labelled

- App counts are **installations in the reviewed organizations**, summed. They are not distinct apps and do not include apps owned by the enterprise itself, which the API only exposes to a GitHub App token.
- SSH key counts are **SSO-authorized credentials only**. Deploy keys and other SSH keys are repository or user level and out of scope.

### Ruleset coverage

For each organization the report shows how many non-archived repositories are targeted by active enterprise and organization rulesets, split by ruleset source (enterprise or organization) and by target (branch, tag, push, repository). It never inspects a repository's own settings.

Default-branch coverage is **tri-state**: a repository is *covered*, *not covered* or *unknown*.

- A rule for `refs/heads/main` only counts for repositories whose default branch is `main`; `main` and `master` are never assumed.
- `~DEFAULT_BRANCH` counts. `~ALL` with exclusions counts only when the exclusions provably do not match the default branch.
- Unknown covers: truncated repository or ruleset lists, unsupported conditions, missing custom property data and unknown default branch names. Unknown is **never** reported as a gap; it raises an Info finding instead. A *No coverage* finding needs a complete evaluation with zero provable repositories.
- Archived repositories are excluded from every denominator.

## Install

```sh
gh extension install CallMeGreg/gh-policy-review
```

The repository is private, so installation works for users with access to it. To build locally:

```sh
go build -o gh-policy-review .
gh extension install .
```

## Usage

```text
gh policy-review --enterprise <slug> [flags]
```

| Flag | Alias | Default | Description |
| ---- | ----- | ------- | ----------- |
| `--enterprise` | `-e` | | GitHub Enterprise slug (**required**) |
| `--hostname` | `-u` | `github.com` | GitHub host or URL: `github.com`, `<tenant>.ghe.com` or a GHES hostname |
| `--output` | `-o` | `policy-review-<enterprise>-<date>.md` | Path of the Markdown report |
| `--json` | | | Also write the report as JSON |
| `--orgs` | | all | Review only these organizations (comma separated) |
| `--max-orgs` | | `0` (all) | Review at most this many organizations |
| `--enterprise-only` | | `false` | Skip the per-organization review |
| `--concurrency` | | `4` | Organizations reviewed in parallel |
| `--fail-on` | | | Exit non-zero when a finding at or above `critical`, `high`, `medium`, `low` or `info` exists |
| `--deployment` | | `auto` | Force `ghec`, `ghec-emu`, `ghec-dr` or `ghes` |

```sh
# GitHub Enterprise Cloud
gh policy-review --enterprise my-enterprise

# GHEC with data residency
gh policy-review -e my-enterprise -u my-tenant.ghe.com

# GHES, enterprise level checks only, plus a JSON copy of the report
gh policy-review -e my-enterprise -u github.example.com --enterprise-only --json report.json

# Two organizations, failing a pipeline on High or Critical findings
gh policy-review -e my-enterprise --orgs org-a,org-b --fail-on high
```

The extension is **read-only**: it only issues GraphQL queries and REST `GET` requests.

### Token scopes

Run the review as an **enterprise owner**. Add scopes with `gh auth refresh`:

```sh
gh auth refresh -h github.com -s admin:enterprise,admin:org,read:audit_log
# managed users (EMU and data residency) also need the SCIM scope
gh auth refresh -h my-tenant.ghe.com -s admin:enterprise,admin:org,read:audit_log,scim:enterprise
```

| Scope | Used for |
| ----- | -------- |
| `admin:enterprise` | Enterprise policies, Actions, runners, audit log streams, licenses, rulesets |
| `admin:org` | Organization settings, installations, fine-grained PAT grants, credential authorizations, webhooks |
| `read:audit_log` | Audit log streaming |
| `scim:enterprise` | SCIM provisioning counts for managed users |

Missing scopes, missing roles and endpoints a deployment lacks (GHES releases differ) become *not evaluated* entries with the reason, not errors. Large enterprises use many requests (roughly 30 per organization); the extension retries transient errors and warns when a run may hit the rate limit. Use `--orgs` or `--max-orgs` to limit it.

## The report

The Markdown report (and the terminal summary) contains:

1. An executive summary with finding counts by severity and the most urgent findings.
2. **Findings** ranked Critical to Info, each with scope, detail and recommendation. The same finding raised by several organizations is merged into one row listing them.
3. A **policy matrix** showing the enterprise value and how organizations differ.
4. **Inventory counts** (owners, apps, tokens, runners, streams, rulesets, ...).
5. **Optional settings** (audit log streaming and the manual-check settings above).
6. **Rulesets**: the inventory and the repository coverage described above.
7. Per-organization **scorecards**.
8. **Checks that could not be evaluated**, with the reason and the organizations affected.
9. **Appendix**: the manual review checklist for controls without an API, filtered to the deployment type.

Severity guide: *Critical* is an admin-level grant to everyone or an app with organization administration; *High* is a clear control gap; *Medium* and *Low* deserve review; *Info* is a note such as unknown coverage.

## Development

```sh
go build ./...
go vet ./...
go test ./...
```

Tests use synthetic fixtures only. They never contact GitHub.

```
.
├── main.go                    # Entry point; calls cmd.Root()
├── cmd/
│   ├── root.go                # Cobra root command and flags
│   ├── common.go              # go-gh client, retries, REST paging, GraphQL fragments, pterm helpers
│   ├── review.go              # Orchestration, deployment detection, token scope checks
│   ├── collect_enterprise.go  # Reads enterprise settings (GraphQL ownerInfo + REST)
│   ├── collect_org.go         # Reads organization settings
│   ├── policies.go            # Enterprise policy table with per-organization fallbacks
│   ├── rulesets.go            # Ruleset targeting and tri-state coverage
│   ├── evaluate*.go           # Turns collected data into findings, inventory and rows
│   ├── appendix.go            # Manual review checklist
│   ├── report.go              # Markdown, JSON and terminal output
│   └── *_test.go              # Unit tests with fake API data
├── demo/demo.tape             # VHS script
├── .github/workflows/         # Release and dependency review
└── go.mod
```

### API usage

- Every GitHub API call goes through [cli/go-gh](https://github.com/cli/go-gh) and receives the `--hostname`, so the tool works on GitHub.com, `*.ghe.com` and GHES.
- GraphQL is preferred wherever it exposes the data: enterprise policies (`enterprise.ownerInfo`), the organizations of an enterprise, their `*SettingOrganizations` per-organization breakdowns, rulesets and repository lists. REST is used where GraphQL has no equivalent (Actions, runners, installations, tokens, audit log streams, licenses, OIDC).
- Nothing is assumed: an endpoint that is not documented for a deployment is skipped, and a control without any API is listed in the appendix.

## Recording the demo

[`demo/demo.tape`](demo/demo.tape) is a [VHS](https://github.com/charmbracelet/vhs) script. Replace the enterprise slug and run `vhs demo/demo.tape` to record `demo/demo.gif`.

## Releasing

Releases are automated by [`.github/workflows/release.yml`](.github/workflows/release.yml):

1. Open a PR and check a box in the **Release Type** section of the PR description (Major / Minor / Patch).
2. When the PR merges to `main` (changes to Markdown files alone do not release), the workflow computes the next version, tags it and runs [`cli/gh-extension-precompile`](https://github.com/cli/gh-extension-precompile) with that tag to publish cross-platform binaries.
3. Dependabot PRs default to a patch release; a push without a PR is a patch release.
4. Build provenance attestations are only requested for **public** repositories, because GitHub does not support them for private user-owned repositories.

## License

[MIT](LICENSE)
