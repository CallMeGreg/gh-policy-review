# gh-policy-review

A [GitHub CLI](https://cli.github.com) extension that reviews the **enterprise and organization level policies and controls** of a GitHub enterprise. It writes a report of concerning gaps, excessive permissions, and notable configurations.

Currently supports all GitHub Enterprise deployment options (Cloud, Enterprise Managed Users, Data Residency, and Server).

## Prerequisites

- [GitHub CLI](https://cli.github.com), signed in to the host you want to review (`gh auth login -h <host>`).
- An **enterprise owner** account. Organization checks also need owner access to each organization; anything the account cannot read is reported as *not evaluated*.
- These token scopes, added with `gh auth refresh`:

  ```sh
  gh auth refresh -h github.com -s admin:enterprise,admin:org,read:audit_log
  # Managed users (EMU and Data Residency) also need the SCIM scope
  gh auth refresh -h my-tenant.ghe.com -s admin:enterprise,admin:org,read:audit_log,scim:enterprise
  ```

  | Scope | Used for |
  | ----- | -------- |
  | `admin:enterprise` | Enterprise policies, Actions, runners, audit log streams, license compliance policy, rulesets |
  | `admin:org` | Organization settings, installations, fine-grained PAT grants, credential authorizations, webhooks |
  | `read:audit_log` | Audit log streaming |
  | `scim:enterprise` | SCIM provisioning counts for managed users |

## Installation

```sh
gh extension install CallMeGreg/gh-policy-review
```

Upgrade with `gh extension upgrade policy-review`.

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

### Report

Every report format has the same sections:

1. **Executive summary**: finding counts by severity and the most urgent findings.
2. **Findings**: ranked Critical to Info, each with its scope, detail and recommendation. The same finding raised by several organizations is merged into one entry listing them.
3. **Policy matrix**: each enterprise value and how organizations differ.
4. **Inventory**: counts of owners, members, apps, tokens, secrets, streams, rulesets and more.
5. **Optional settings**: opt-in controls read through the API, colored 🟢 *Enabled*, 🟡 *Not configured* or *Partially*, and ⚪ *Not evaluated*.
6. **Requires manual review**: settings the extension cannot verify automatically, with links to the GitHub settings pages.
7. **Rulesets**: the ruleset inventory and repository coverage.
8. **Organization scorecards**.
9. **Checks that could not be evaluated**: the reason and the organizations affected.
10. **Appendix A**: the remaining manual review checklist for the deployment type, with links. Items already under *Requires manual review* are not repeated.
11. **Appendix B**: the access used.

The terminal shows a summary: severity counts, top findings, colored optional settings, and the *Requires manual review* links.

> [!TIP]
> **Severity guide**:
> - *Critical* is an admin-level grant to everyone or an app with organization administration permission;
> - *High* is a clear control gap;
> - *Medium* and *Low* deserve review;
> - *Info* is a note that needs no action.

### Deployments

| Deployment | How it is detected |
| ---------- | ------------------ |
| GitHub Enterprise Cloud (GHEC) | `github.com` |
| GHEC with Enterprise Managed Users (EMU) | `github.com` plus an OIDC identity provider, or enterprise owners with managed usernames (`login_shortcode`). Force it with `--deployment ghec-emu`. |
| GHEC with data residency | `<tenant>.ghe.com` (always managed users) |
| GitHub Enterprise Server (GHES) | any other host; the version is read from `GET /meta` |

> [!NOTE]
> Checks a deployment does not support are skipped. Missing scopes, missing roles, and endpoints a deployment lacksbecome *not evaluated* entries with the reason, instead of failing the run. Large enterprises need roughly 30 requests per organization. The extension retries transient errors and warns when a run may hit the rate limit; use `--orgs` or `--max-orgs` to review fewer organizations.

## What is reviewed

| Area | Reviewed through the API | Manual review (no API) |
| ---- | ------------------------ | ---------------------- |
| **Identity and access governance** | Enterprise and organization owner counts; members and teams; outside collaborators; SAML identity provider; organizations without SAML; SCIM provisioning counts; IP allow lists (disabled, broad ranges, installed-app and user-level enforcement); enterprise roles and organization roles; GitHub App installations per organization, highlighting **org-admin and repo-admin level permissions**; fine-grained PAT grants; SSO-authorized classic PATs, SSH keys and OAuth tokens | SAML enforcement, PAT policy settings, OAuth app restrictions, enterprise-owned apps, GHES built-in accounts and site administrators |
| **Enterprise and organization policies** | Base permission, repository creation, private forking, visibility changes, deletion and transfer, issue deletion, outside collaborator invitations, deploy key policy, and 2FA requirement and methods, each with the per-organization fallback; enterprise and organization rulesets (rules, targeting, bypass actors); **ruleset coverage of repositories** (see below); license compliance policy | Package firewall, remaining repository policy options (Pages, projects, discussions) |
| **CI/CD and Actions security** | Allowed actions, wildcard allow lists, SHA pinning, default `GITHUB_TOKEN` permissions, Actions approving pull requests, fork pull request approval and private-fork workflow settings, organization secret counts and visibility | None |
| **Runner and network architecture** | Enterprise and organization runner groups and self-hosted runners: persistent versus ephemeral runners, groups open to public repositories or to all organizations | GHES appliance network and administrative access |
| **Monitoring and auditability** | Audit log streams (none, paused, partial, healthy), organization webhooks (HTTP, TLS verification disabled, no secret), security contact, license compliance policy | **Audit log source IP disclosure, API request events and Git events** |

> [!TIP]
> Large enterprises need roughly 30 requests per organization.

### Optional settings

The *Optional settings* section shows opt-in controls that the API can read: audit log streaming (*Enabled*, *Partially*, *Not configured*), the enterprise IP allow list, SCIM provisioning, and the license compliance policy (`GET /enterprises/{enterprise}/license-compliance/policies/default`, GHEC only).

### Requires manual review

Settings the extension cannot verify automatically are listed separately, with a link built from the host and the enterprise slug:

| Setting | Confirm at |
| ------- | ---------- |
| Audit log: include source IP addresses | `https://<host>/enterprises/<slug>/settings/audit-log/event_settings` |
| Audit log: API request events | `https://<host>/enterprises/<slug>/settings/audit-log/event_settings` |
| Package firewall (GHEC) | `https://<host>/enterprises/<slug>/settings/policies/package_firewall` |
| Enterprise-owned GitHub Apps (GHEC) | `https://<host>/enterprises/<slug>/settings/apps` |
| SAML enforcement (GHEC, when an IdP is configured) | `https://<host>/enterprises/<slug>/settings/security` |

API request events are only delivered to audit log streams, so a missing event proves nothing about the setting. Appendix A links the remaining checks the same way. Pages without a confirmed route link to the enterprise overview and describe the navigation. GHES appliance checks link to the Management Console (`https://<host>/setup`).

### How counts are labelled

- App counts are **installations in the reviewed organizations**, regardless of who owns the app. They do not measure distinct apps or enterprise ownership. Check enterprise-owned apps under *Requires manual review* on GHEC.
- SSH key counts are **SSO-authorized credentials only**. Deploy keys and other SSH keys are repository or user level and out of scope.

### Ruleset coverage

For each organization, the report shows how many non-archived repositories active enterprise and organization rulesets target. The counts are split by ruleset source (enterprise or organization) and by target (branch, tag, push, repository). A repository's own settings are never inspected.

Default-branch coverage has three states: *covered*, *not covered* or *unknown*.

- A rule for `refs/heads/main` only counts for repositories whose default branch is `main`; `main` and `master` are never assumed.
- `~DEFAULT_BRANCH` counts. `~ALL` with exclusions counts only when the exclusions provably do not match the default branch.
- *Unknown* covers truncated repository or ruleset lists, unsupported conditions, missing custom property data and unknown default branch names. Unknown is **never** reported as a gap and raises no finding. A *No coverage* finding needs a complete evaluation with zero repositories provably covered.
- Archived repositories are excluded from every denominator.

## License

[MIT](LICENSE)
