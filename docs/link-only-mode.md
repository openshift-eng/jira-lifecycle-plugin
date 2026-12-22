# Jira Link-Only Mode

## Overview

Link-only mode is an opt-in feature that restricts the jira-lifecycle-plugin
to creating Jira remote links from issues to GitHub pull requests. When
enabled for a repository, all lifecycle management (labels, comments, state
transitions, cherry-picks, verification) is disabled; issue-comment commands
such as `/jira refresh` are ignored.

This is designed for repositories that want Jira issue traceability through
remote links without the full lifecycle automation.

## Configuration

Add a `link_only` block under the repository in the plugin configuration:

```yaml
orgs:
  my-org:
    repos:
      my-repo:
        link_only:
          allowed_projects:
            - ACM
            - OCPBUGS
```

### Configuration rules

- **`allowed_projects`** is required and must be nonempty. Each entry must be
  a valid Jira project key: 2 or more alphanumeric characters starting with a
  letter (e.g. `ACM`, `OCPBUGS`). Keys are matched case-insensitively.
- If `link_only` is present but `allowed_projects` is empty or contains
  invalid keys, the configuration is rejected at startup and on reload.
- Writing `link_only: null` explicitly in YAML is rejected; remove the key
  entirely to use lifecycle mode.
- A repository with any `link_only` configuration (even invalid) will never
  fall back to legacy lifecycle behavior at runtime.
- On config reload failure (invalid YAML, invalid `link_only`, or explicit
  null), the last valid configuration is retained and an error is logged.
  Startup rejects the configuration outright.

## Behavior

### Supported events

Link-only mode processes only two pull request event types:

1. **PR opened** - When a PR is opened with a Jira issue key in the title.
2. **PR title edited** - When a maintainer edits the PR title to reference a
   different Jira issue. Same-title edits (e.g. description-only changes) are
   ignored.

### Authorization

Before any Jira API call, the plugin verifies that the webhook sender has
**write or higher** permission on the base repository using the GitHub
collaborator permission API. This ensures only authorized contributors can
trigger Jira operations.

The following permission levels are authorized:
- `admin`
- `maintain`
- `write`

The following are denied:
- `triage`
- `read`
- `none`
- Any unknown permission string

**Fail-closed behavior:** Missing sender identity, permission check errors,
or insufficient permissions silently prevent all Jira calls. No GitHub
comments, labels, or error messages are created.

### Issue key validation

The plugin validates issue keys at multiple stages:

1. **Title parsing** - The key must match the standard Jira format
   (`PROJECT-123`). Titles with `NO-JIRA`, `NO-ISSUE`, or `UPSTREAM-SYNC`
   are skipped.
2. **Project allowlist** - The parsed project key is checked against
   `allowed_projects` before any Jira API call.
3. **Key grammar** - The canonical key must have a project prefix of 2 or
   more uppercase alphanumeric characters starting with a letter, and a
   positive numeric ID with no leading zeros.
4. **Jira verification** - After the Jira lookup, the returned issue's
   canonical project key must match both the parsed title prefix and the
   allowlist, the resolved issue ID must consist solely of positive decimal
   digits, and the returned key must agree with the requested key.

### Remote link creation

When all checks pass, the plugin creates (or updates) a Jira remote link
pointing to the GitHub PR. The link is idempotent: re-opening or re-editing
with the same title and URL will not create duplicates. If the PR title
changes, the existing remote link's title is updated.

### What is NOT done

In link-only mode, the plugin does NOT:
- Add or remove GitHub labels
- Create GitHub comments
- Transition Jira issue states
- Process `/jira` commands (refresh, cc-qa, cherry-pick, backport)
- Handle review events
- Manage cherry-picks or backports
- Run pre-merge verification

## Workflow: external PR with maintainer title edit

A common workflow for external contributions:

1. An external contributor opens a PR with a descriptive title (no Jira key).
2. A repository maintainer (with write permission) edits the PR title to
   include the relevant Jira issue key (e.g. `ACM-1234: Fix widget`).
3. The plugin detects the title change, verifies the maintainer's write
   permission, and creates a Jira remote link.

This allows external contributors to submit PRs without needing Jira access,
while maintainers can link the work to the appropriate Jira issue.

## Relationship to existing behavior

- Repositories **without** `link_only` configuration continue to use the full
  lifecycle plugin behavior unchanged.
- Repositories **with** `link_only` configuration (even if misconfigured)
  never fall back to lifecycle behavior. This prevents accidental label or
  comment mutations when link-only mode is intended.
- The `link_only` and `branches` configurations are mutually exclusive in
  practice: a repository in link-only mode ignores all branch-level lifecycle
  options.
