# gh-policy-review

A [GitHub CLI](https://cli.github.com) extension that reviews the **enterprise and organization level policies and controls** of a GitHub enterprise. It writes a report (PDF by default, or Markdown or JSON) of concerning gaps, excessive permissions, inventory counts and optional settings. Settings that no API exposes are linked to the page where you can confirm them.

For every policy the enterprise level setting is read first. When the enterprise does **not** enforce a policy (for example `NO_POLICY` for the base repository permission), the report shows which organizations choose a concerning value instead. Individual repository settings are not reviewed.

It works with GitHub Enterprise Cloud (including Enterprise Managed Users and data residency on `*.ghe.com`) and GitHub Enterprise Server. The extension is **read-only**: it only sends GraphQL queries and REST `GET` requests.

## Prerequisites

- [GitHub CLI](https://cli.github.com) 2.x, signed in to the host you want to review (`gh auth login -h <host>`).
- An **enterprise owner** account. Organization checks also need owner access to each organization; anything the account cannot read is reported as *not evaluated*.
- These token scopes, added with `gh auth refresh`:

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

  The extension warns at startup if the token seems to be missing a scope.

## Installation

```sh
gh extension install CallMeGreg/gh-policy-review
```

The repository is private, so only users with access to it can install the extension. Upgrade with `gh extension upgrade policy-review`.

## Usage

```text
gh policy-review --enterprise <slug> [flags]
```

| Flag | Alias | Default | Description |
| ---- | ----- | ------- | ----------- |
| `--enterprise` | `-e` | | GitHub Enterprise slug (**required**) |
| `--hostname` | `-u` | `github.com` | GitHub host or URL: `github.com`, `<tenant>.ghe.com` or a GHES hostname |
| `--format` | `-f` | `pdf` | Report format: `pdf`, `markdown` (or `md`) or `json` |
| `--output` | `-o` | `policy-review-<enterprise>-<date>.<pdf\|md\|json>` | Path of the report file |
| `--json` | | | Also write a JSON copy to a separate path, e.g. `-o review.pdf --json review.json` |
| `--orgs` | | all | Review only these organizations (comma separated) |
| `--max-orgs` | | `0` (all) | Review at most this many organizations |
| `--enterprise-only` | | `false` | Skip the per-organization review |
| `--concurrency` | | `4` | Organizations reviewed in parallel |
| `--fail-on` | | | Exit non-zero when a finding at or above `critical`, `high`, `medium`, `low` or `info` exists |
| `--deployment` | | `auto` | Force `ghec`, `ghec-emu`, `ghec-dr` or `ghes` |

```sh
# GitHub Enterprise Cloud: writes policy-review-my-enterprise-<date>.pdf
gh policy-review --enterprise my-enterprise

# Markdown report instead of PDF
gh policy-review -e my-enterprise --format markdown

# GHEC with data residency, JSON report at a chosen path
gh policy-review -e my-enterprise -u my-tenant.ghe.com -o review.json

# GHES, enterprise level checks only, PDF plus a JSON copy
gh policy-review -e my-enterprise -u github.example.com --enterprise-only --json report.json

# Two organizations, failing a pipeline on High or Critical findings
gh policy-review -e my-enterprise --orgs org-a,org-b --fail-on high
```

### Report formats

- **PDF** (default): a paginated, landscape report with a contents page, bookmarks, colored severities and statuses, and clickable links to the settings pages listed for manual review. The fonts are embedded, so it looks the same on every platform.
- **Markdown**: the same content as headings, tables and checklists, for pull requests, wikis or issues.
- **JSON**: the same data in a machine-readable form. Statuses are plain strings. Manual checks carry `id`, `reason`, `url` and `linkType` fields in `manualReview` and `manualReviewChecklist`.

When `--format` is not given, an `--output` file name ending in `.pdf`, `.md`/`.markdown` or `.json` picks the format. A `--format` that contradicts a known extension (for example `--format json -o review.pdf`) is an error. Any other file name gets the format from `--format`.

The JSON copy cannot share the PDF or Markdown report's path, including the default filename. If both outputs are JSON and point to the same file, the extension writes it once.

Every format has the same sections:

1. **Executive summary**: finding counts by severity and the most urgent findings.
2. **Findings**: ranked Critical to Info, each with its scope, detail and recommendation. The same finding raised by several organizations is merged into one entry listing them.
3. **Policy matrix**: each enterprise value and how organizations differ.
4. **Inventory**: counts of owners, apps, tokens, runners, streams, rulesets and more.
5. **Optional settings**: opt-in controls read through the API, colored 🟢 *Enabled*, 🟡 *Not configured* or *Partially*, and ⚪ *Not evaluated*.
6. **Requires manual review**: settings the extension cannot verify automatically, with links to GitHub settings and directions for checks at external providers.
7. **Rulesets**: the ruleset inventory and repository coverage.
8. **Organization scorecards**.
9. **Checks that could not be evaluated**: the reason and the organizations affected.
10. **Appendix A**: the remaining manual review checklist for the deployment type, with links. Items already under *Requires manual review* are not repeated.
11. **Appendix B**: the access used.

The terminal shows a summary: severity counts, top findings, colored optional settings, and the *Requires manual review* links.

Severity guide: *Critical* is an admin-level grant to everyone or an app with organization administration permission; *High* is a clear control gap; *Medium* and *Low* deserve review; *Info* is a note, such as unknown coverage.

### Deployments

| Deployment | How it is detected |
| ---------- | ------------------ |
| GitHub Enterprise Cloud (GHEC) | `github.com` |
| GHEC with Enterprise Managed Users (EMU) | `github.com` plus an OIDC identity provider, or enterprise owners with managed usernames (`login_shortcode`). Force it with `--deployment ghec-emu`. |
| GHEC with data residency | `<tenant>.ghe.com` (always managed users) |
| GitHub Enterprise Server (GHES) | any other host; the version is read from `GET /meta` |

Checks a deployment does not support are skipped. Missing scopes, missing roles, and endpoints a deployment lacks (GHES releases differ) become *not evaluated* entries with the reason, instead of failing the run. Large enterprises need roughly 30 requests per organization. The extension retries transient errors and warns when a run may hit the rate limit; use `--orgs` or `--max-orgs` to review fewer organizations.

## What is reviewed

| Area | Reviewed through the API | Manual review (no API) |
| ---- | ------------------------ | ---------------------- |
| **Identity and access governance** | Enterprise and organization owner counts; outside collaborators; users with 2FA disabled; SAML identity provider (and weak SHA-1 algorithms); organizations without SAML; SCIM provisioning counts; IP allow lists (disabled, broad ranges); verified domains and notification restrictions; enterprise roles and organization roles; GitHub App installations per organization, highlighting **org-admin and repo-admin level permissions**; fine-grained PAT grants and pending requests; SSO-authorized classic PATs, SSH keys and OAuth tokens | SAML enforcement, SCIM health, MFA at the identity provider, break-glass access, PAT policy settings, OAuth app restrictions, enterprise-owned apps, SSH certificate authorities |
| **Enterprise and organization policies** | Base permission, repository creation, private forking, visibility changes, deletion and transfer, issue deletion, outside collaborator invitations, protected-branch updates, dependency insights, deploy key policy, 2FA requirement and methods, and member purchases, each with the per-organization fallback; enterprise and organization rulesets (rules, targeting, bypass actors); **ruleset coverage of repositories** (see below); license compliance policy and seat usage | Package firewall, remaining repository policy options, ruleset content |
| **CI/CD and Actions security** | Allowed actions, wildcard allow lists, SHA pinning, default `GITHUB_TOKEN` permissions, Actions approving pull requests, fork pull request approval and private-fork workflow settings, organization secret and variable counts and visibility, OIDC subject claim templates, OIDC custom repository property inclusions | OIDC issuer (write-only API) and cloud trust policies, runner image hygiene |
| **Runner and network architecture** | Enterprise and organization runner groups and runners, self-hosted runner counts, persistent versus ephemeral and offline runners, groups open to public repositories or to all organizations, GitHub-hosted larger runners and network configurations | Egress filtering, network segmentation, GitHub IP ranges in firewalls, GHES appliance network and TLS |
| **Monitoring and auditability** | Audit log streams (none, paused, partial, healthy), organization webhooks (HTTP, TLS verification disabled, no secret), security contact, license seats and the license compliance policy, GHES license expiry | **Audit log source IP disclosure, API request events and Git events**, alerting and retention, GHES log forwarding and backups |

Out of scope: individual repository configuration and GitHub Advanced Security (secret scanning, code scanning, Dependabot).

### Optional settings

The *Optional settings* section shows opt-in controls that the API can read: audit log streaming (*Enabled*, *Partially*, *Not configured*), the enterprise IP allow list, email notification restrictions, OIDC custom property claims, private networking for GitHub-hosted runners, SCIM provisioning, and the license compliance policy (`GET /enterprises/{enterprise}/license-compliance/policies/default`, GHEC only). Their states are never inferred from other data.

### Requires manual review

Settings the extension cannot verify automatically are listed separately, with a link built from the host and the enterprise slug:

| Setting | Confirm at |
| ------- | ---------- |
| Audit log: include source IP addresses | `https://<host>/enterprises/<slug>/settings/audit-log/event_settings` |
| Audit log: API request events | `https://<host>/enterprises/<slug>/settings/audit-log/event_settings` |
| Package firewall (GHEC) | `https://<host>/enterprises/<slug>/settings/policies/package_firewall` |
| Enterprise-owned GitHub Apps (GHEC) | `https://<host>/enterprises/<slug>/settings/apps` |
| Actions OIDC issuer and cloud trust policies | `https://<host>/enterprises/<slug>/settings/actions/oidc-configuration`; confirm trust policies with each cloud provider |
| SAML enforcement (GHEC, when an IdP is configured) and SCIM health (managed users, when SCIM cannot be read) | `https://<host>/enterprises/<slug>/settings/security` |

API request events are only delivered to audit log streams, so a missing event proves nothing about the setting. Appendix A links the remaining checks the same way. Pages without a confirmed route link to the enterprise overview and describe the navigation. GHES appliance checks link to the Management Console (`https://<host>/setup`). Checks outside GitHub, such as identity provider MFA or runner egress, have no link.

### How counts are labelled

- App counts are **installations in the reviewed organizations**, regardless of who owns the app. They do not measure distinct apps or enterprise ownership. Check enterprise-owned apps under *Requires manual review* on GHEC.
- SSH key counts are **SSO-authorized credentials only**. Deploy keys and other SSH keys are repository or user level and out of scope.

### Ruleset coverage

For each organization, the report shows how many non-archived repositories active enterprise and organization rulesets target. The counts are split by ruleset source (enterprise or organization) and by target (branch, tag, push, repository). A repository's own settings are never inspected.

Default-branch coverage has three states: *covered*, *not covered* or *unknown*.

- A rule for `refs/heads/main` only counts for repositories whose default branch is `main`; `main` and `master` are never assumed.
- `~DEFAULT_BRANCH` counts. `~ALL` with exclusions counts only when the exclusions provably do not match the default branch.
- *Unknown* covers truncated repository or ruleset lists, unsupported conditions, missing custom property data and unknown default branch names. Unknown is **never** reported as a gap; it raises an Info finding instead. A *No coverage* finding needs a complete evaluation with zero repositories provably covered.
- Archived repositories are excluded from every denominator.

## License

[MIT](LICENSE)
