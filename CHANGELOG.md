# Changelog

All notable changes to **ContentOps powered by SecM8** are recorded
here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and versioning follows [Semantic Versioning 2.0](https://semver.org/).

This project uses [Conventional Commits](https://www.conventionalcommits.org/)
for commit messages. Future releases will be generated automatically
from the commit history.

## [Unreleased]

> Ships as a `-beta.1` pre-release: two new asset kinds, a metadata
> model split and new config fields. See **Upgrading** below.

### Upgrading

- **Pull requests are linted on what they change.** `validate.yml` already
  passes `--changed-since origin/<base>`. A person's pull request that
  changes only detections now shows and enforces lint findings for the
  detections it changes (plus PAYLOAD007/009, which a change can trigger
  elsewhere). Untouched files are counted in one "Not shown" line. A PR
  can only get greener, never redder. Full lint, as before, still runs
  on the pipeline's own PRs (imports), on PRs that change anything
  outside `detections/`, and nightly on main (`lint-regression`, still
  failing on errors). `config/lint_custom.yml`: `skip_branches` is now
  `bot_branches` (the old name is still read); custom rules no longer
  skip those branches but only inform there. See
  [`docs/reference/custom-lint-rules.md`](docs/reference/custom-lint-rules.md).
- **New support kinds default to `monitor`.** With an untouched tenant
  secret the next scheduled `drift.yml` / `collect.yml` run proposes
  every portal automation rule as a new file; `apply` skips the new
  kinds and `prune` refuses them. Opt in per kind with
  `assetModes: {sentinel_automation_rule: managed, sentinel_playbook: managed}`
  after reviewing the first import. Full ladder, kill switch
  (`CONTENTOPS_DISABLED_KINDS` repository variable) and the test pins a
  fork may need to re-sync:
  [`docs/operations/upgrading-to-support-assets.md`](docs/operations/upgrading-to-support-assets.md).
- **`prune` refuses a kind with zero local envelopes** but remote
  items unless `--allow-empty-kind` (all kinds, not only the new ones).
- **Dependabot pull requests in your fork.** `.github/dependabot.yml`
  arrives with this sync, so Dependabot opens up to three grouped pull
  requests a week: Python pins, GitHub Actions pins, pre-commit hooks.
  Merging them is optional, because the next sync brings the same bumps.
  To switch them off, set `open-pull-requests-limit: 0` or delete the
  file: [`docs/operations/upstream-sync.md`](docs/operations/upstream-sync.md#dependabot-pull-requests).

### Added

- **The version bump is done for you.** Every change to a detection needs
  a new `version`, and authors used to add it by hand after CI went red.
  - `contentops version-bump` gives each detection a branch changed the
    next patch version, with the same rules as the CI check (shared in
    `contentops/version_bump.py`). Already bumped, formatting-only, new
    and deleted files are left alone, so running it twice changes
    nothing. `--check` only reports; `--json` is for the bot.
  - The version-bump bot (`.github/workflows/version-bump.yml`) runs it on
    every pull request from a branch of the repository that changes
    detections, pushes one signed-off commit and leaves one plain comment
    for the author. On by default; the repository variable
    `CONTENTOPS_AUTO_VERSION_BUMP=false` turns it off. The tool comes from
    the base branch, so the pull request's own code never runs with the
    write token. With the built-in token GitHub holds the bot's
    commit's checks until a reviewer clicks **Approve workflows to
    run** on the pull request (or the author pushes again); with
    `AUTO_PR_TOKEN` they start at once. The bot runs the engine through
    `scripts/version_bump_bot.py` with `python -I` (never the CLI, which
    loads a `.env`), and the pull request checkout keeps no credentials.
    A symbolic link is never followed: a changed detection that is, or
    loads, one fails the version check, and the bot asks for the file
    itself instead of reading or rewriting what the link points to. File
    names, rule ids and versions from the pull request are logged on one
    line each by the bot, the version check and `contentops
    version-bump`, so they never act as a workflow command (`--json`
    writes `::` and `##[` as JSON escapes; the decoded report is the
    same). The bot's push only goes through while the branch is still at
    the tip it read (`--force-with-lease`): a reset the author
    force-pushed meanwhile is never undone, and a new push from the
    author simply runs the bot again. The tool is checked out at
    `github.sha` (the base branch's latest commit, where the workflow
    itself comes from), not the event's `pull_request.base.sha`: on a
    pull request opened before the bot existed that was an older commit
    without the bot, and the run failed.
  - A detection the base branch also changed since the pull request
    started is not bumped: bumping from the branch's start could land on
    the base branch's version (also when the base branch renamed it).
    The same goes for a detection the author already bumped by hand: two
    different contents could otherwise share one version after the
    merge. The comment asks the author to bring the base branch in
    first; the next run then bumps it.
  - The version check in `validate.yml` tells the author the bot adds the
    bump. `bump_patch_in_text` now keeps Windows line endings (it skipped
    a `version:` line ending in `\r\n`), and the check reads git output as
    UTF-8 on Windows too, with line endings ignored as before (a playbook
    sidecar stored with CRLF is not a change).
- **Built-in rule severities per deployment.** `builtin:` in
  `config/lint_custom.yml` sets the severity of built-in warning and info
  rules (e.g. `META001: info` to quiet it, `META004: error` to require
  references). Error rules cannot be changed, an escalated error
  (`policy.scaffoldStrict`) is never lowered, and there is no "off".
- **`contentops doctor` checks `config/lint_custom.yml`.** WARN when there
  is none (optional), FAIL when it does not load (lint would fail too).
  `doctor --fix` copies `config/lint_custom.yml.example` into place for a
  new deployment; it never overwrites an existing file.
- **Lint run summary, `--changed`, first import.** Inside Actions, lint
  appends a summary to the run page (scope, one row per rule, "start
  here" with the files with errors and a fix hint per rule).
  `contentops lint --changed` runs a pull request's check locally against
  the merge base. A first import (the base holds no detection files yet)
  reports every finding and fails only on a file that does not load.
- **Lint findings on the pull request diff.** Inside GitHub Actions,
  `contentops lint` prints workflow-command annotations
  (`::error file=...,line=...,title=<rule>::...`), so a finding shows on
  the file in the PR's *Files changed* view, not only in the job log.
  With `--changed-since` (as `validate.yml` runs it) every finding on a
  changed file is annotated; elsewhere only findings that fail the run
  and `CUSTOM000`. `--annotations auto|on|off` (default `auto` = on when
  `GITHUB_ACTIONS=true`); annotations never change the exit code.
- **Custom lint rules (`config/lint_custom.yml`).** A deployment lists
  its own checks without code: per asset kind, a list of fields of which
  at least one must be filled (e.g. a description), with `severity`
  (`error` fails lint, `warning` / `info` only report), an optional
  `min_length` and `scope`. `scope: changed` (default) checks only the
  detections a pull request adds or changes: `validate.yml` passes the
  new `contentops lint --changed-since origin/<base>`. Custom rules skip
  the pipeline's own drift / collect / emergency-disable / lock PRs
  (`skip_branches`). A broken file or a field path that no model or file
  knows (a typo) is the new `CUSTOM000` error. `--custom-report` shows
  how many existing detections would fail, without failing. Example:
  `config/lint_custom.yml.example`; reference:
  [`docs/reference/custom-lint-rules.md`](docs/reference/custom-lint-rules.md).
- **`sentinel_automation_rule` asset kind.** Sentinel automation rules —
  including incident-suppression (close) rules — as code:
  `Microsoft.SecurityInsights/automationRules` (api `2025-09-01`), ETag
  PUT, projection-hash verification, drift and prune. Envelopes
  reference playbooks and analytics by envelope id (`playbook:`,
  `analytic:`) which the handler resolves at apply time and `collect`
  reverses, so no subscription / tenant GUIDs live in `detections/`
  (new gitleaks rule). A close action with no conditions is refused
  (PAYLOAD014); expired rules import as `deprecated`. Playbooks apply
  first and automation rules last. Doc:
  [`docs/assets/sentinel_automation_rules.md`](docs/assets/sentinel_automation_rules.md).
- **`sentinel_playbook` asset kind.** Consumption Logic App playbooks as
  code: `<id>.yml` envelope plus `<id>.workflow.json` sidecar (designer
  export, inlined by the loader), declared managed-identity API
  connections deployed before the workflow, declared `roleAssignments`
  verified and reported with the exact `az` command but never assigned,
  managed-tag-only discovery with `collect --asset sentinel_playbook
  --adopt <name>`, optional `playbooksResourceGroup` per workspace. Doc:
  [`docs/assets/sentinel_playbooks.md`](docs/assets/sentinel_playbooks.md).
- **Per-kind management modes** (`assetModes` on each workspace and on
  `defender:`): `managed` or `monitor`; `config validate` prints the
  effective table; `conformance` L5 gains `rbac_automation_write`,
  `rbac_playbook_write` and `sentinel_automation_contributor` checks.
- **`SupportAssetMetadata`**: the lighter metadata model for the
  support kinds (`severity` / `tactics` / `expectedAlertsPerDay` /
  `fpHandling` optional); `RuleMetadata` is unchanged for detection
  kinds. Support kinds get only META001 / META002 / META008.
- **Lint rules PAYLOAD007–010, 012, 014** for the support kinds.
- `contentops new sentinel_automation_rule` / `sentinel_playbook`
  scaffolds; `scripts/check_version_bump.py` treats a changed
  `.workflow.json` as a change to its envelope.

- **Docs: why collected watchlists carry no rows.** `rawContent` is
  input-only on the ARM watchlist resource and collect does not read
  `watchlistItems`, so a first collect writes every watchlist as a
  metadata-only envelope: `apply` skips it, drift compares the
  definition only. The watchlist asset page now has a section with the
  API facts, what each operation covers and the three ways to handle
  it (portal-owned rows, hand-populated `rawContent` with a
  personal-data caution, or a future opt-in item collect tracked as an
  open gap); linked from the collect page, asset coverage, the
  troubleshooting page and the deployment-fork walkthrough.

- **`docs/operations/deployment-fork-walkthrough.md`.** One ordered page
  for a team's first day with a private deployment fork under
  organization rulesets: decisions, fork and clone, repository settings,
  Azure identity, the first collect (held checks, scanner false
  positives, rebase instead of *Update branch*, merge commit), the
  rolling pull requests, state adoption with the summary line to
  expect, status pages, the steady-state schedule, an evidence table
  and the pitfalls seen in the field. Linked from the README, quickstart,
  onboarding, operator guide, the validation runbook, the adoption page
  and the GitHub Actions setup page.
- **`upstream-sync.md` §2b — deployment fork sync by pull request.** How
  to see whether the mirror moved (three git commands, read the
  CHANGELOG diff), the merge-commit procedure with conflict rules per
  file, and what to do afterwards: rebase open collect/drift PRs rather
  than *Update branch*, rolling PRs refresh themselves, settings
  survive. The weekly team routine points at it.

- **Lint rule KQL009: query-length advisory (warning).** Fires when a
  Sentinel `query` or Defender `queryText` exceeds 10,000 characters,
  the figure Microsoft documents for a Sentinel analytics rule. The
  message names the usual cause (a static list that belongs in a
  watchlist or a user-defined function) and is phrased per asset kind;
  for `defender_custom_detection`, which documents no limit, it is
  advisory. Warning severity, so the default `validate` gate does not
  block on it. Pinned by `tests/v2/test_lint_query_length.py` and the
  severity table in `tests/v2/test_lint_coverage.py`.

- **Opt-in PR landing for generated output (`CONTENTOPS_LAND_VIA_PR`).**
  `status-refresh.yml`, `coverage.yml` and `report.yml` used to `git push`
  their regenerated status pages, Navigator layer / badge and reports
  straight to `main`. On a deployment whose ruleset requires a pull
  request or a required workflow, that push is rejected with `GH013`
  whatever token is used. Setting the repo variable
  `CONTENTOPS_LAND_VIA_PR=true` now switches the three workflows to the
  shared `auto-pr` action on fixed rolling branches (`status/refresh`,
  `coverage/refresh`, `report/refresh`): one PR each, updated in place on
  every run, the same event restrictions as before (coverage / report
  write back on push-to-main only), intended paths only, no empty PRs.
  Unset keeps the direct push — the upstream default. `status-refresh.yml`
  and `report.yml` gain `pull-requests: write` for that mode. Result: one
  workflow definition serves unprotected and ruleset-protected `main`
  branches without fork-local edits.
- **The `auto-pr` token fallback is visible.** Every caller now passes a
  non-secret `token-source` label alongside the token; when a PR is about
  to be opened with `GITHUB_TOKEN` the action emits a `::warning::` and a
  step-summary entry explaining that the PR's `pull_request` workflows are
  held for manual approval (so under a required-workflow ruleset it cannot
  merge) and how to recover — *Approve and run*, then code-owner review —
  or make it automatic with an approved `AUTO_PR_TOKEN`. Informational
  only: token selection is unchanged and an expired or unapproved PAT
  still fails explicitly. `emergency-disable.yml` reports the same.
- **Protected-fork validation runbook**
  ([`protected-fork-validation.md`](docs/operations/protected-fork-validation.md)):
  layered checks for a deployment fork under organization rulesets —
  licence wiring, PR landing, automation token (approval, scopes, owner,
  expiry), required workflows actually running on the PR, independent
  code-owner approval, index line endings, schedule eligibility, and
  Azure token exchange → Graph → RBAC — each with the evidence to capture
  and a manual fallback. A green run is not treated as proof of
  mergeability.
- **Conformance warns when pull requests can use an identity
  unapproved.** Same-repository pull requests run `integration-deploy`
  in the `integration` environment, and `drift-pr` / the tuning preview
  in `automation`; whatever identity those environments hold is usable
  by anyone who can push a branch. The new L7 check
  `environment_protection[...]` reads the repo's environments and WARNs
  when `integration` has no required reviewer, or when `automation` has
  none under `identity_mode: single`. WARN is a new, non-blocking status
  (text report, JSON and the status page show it; the exit code still
  counts FAIL only), so a deliberate single-identity setup stays valid.
  Result: the PR trust boundary is visible in every conformance run.
- **The tool's KQL is checked against the workspace schema in CI.**
  A new `kql-strict` job in `ci.yml` builds the Kusto.Language wrapper
  (`scripts/build_kql_strict.sh`) and binds every KQL query the tool
  builds against `schemas.json`: the `silent-rules` / telemetry and
  tuning-impact queries, `auto-disabled-rules`, the alert-ledger and
  reconciliation queries, the Navigator firings query and the report's
  table-health probe, with a deliberately broken control query to prove
  the binding runs. Those
  tests used to skip in CI, which has no .NET in the `pytest` job;
  `CONTENTOPS_REQUIRE_KQL_STRICT` now makes a missing wrapper fail the
  job instead. Result: a typo'd column or function in any of these
  queries turns the PR's `kql-strict` check red instead of failing the
  scheduled run. Not a required check until added to branch protection.
- **Team routine page.** New
  [`docs/operations/team-routine.md`](docs/operations/team-routine.md)
  sets out what a deployment fork needs from its team: a five-minute
  daily look at the drift PR (merge to accept portal changes, or revert
  them in the portal), a weekly sweep of the housekeeping bot PRs and
  the upstream-sync PR (always a merge commit), a "red check -> what to
  do" table for the failures forks have actually hit, and a short
  never-do list. Result: one page to hand a new team member instead of
  a tour of the workflow files. Linked from the Operator Guide.
- **`contentops state adopt` and `state-adopt.yml`.** A tenant deployed
  before ContentOps tracked state showed every rule as `unmanaged`, and
  the only way to fix that was a full redeploy — which re-saves every
  rule (rules can re-run over windows they already covered and raise
  duplicate incidents) and can overwrite template links. `state adopt` runs drift's read-only comparison and
  records each rule that already matches the tenant as managed
  (`status: adopted`), keyed by the local id. Rules that differ are
  listed, never adopted; any listing error aborts before state is
  written; `last_apply_*` and the audit trail are untouched. The
  manual-only `state-adopt.yml` (dry-run by default) runs it in CI and
  pushes the state branch. Result: an existing tenant becomes managed
  without a single write to Azure. See
  [`operations/adopt.md`](docs/operations/adopt.md).

### Changed

- **Dependabot replaces Renovate for the tool's own pins.** Renovate
  never ran (no Renovate pull request was ever opened), so the action
  digests and the Python pins fell behind while `SECURITY.md` said they
  were kept current. `.github/dependabot.yml` updates three ecosystems:
  - pip: the exact pins in `requirements.txt` and `pyproject.toml`
    together; the `>=` dev and build floors stay
    (`versioning-strategy: increase-if-necessary`);
  - GitHub Actions: the workflows **and** every composite action under
    `.github/actions/`, which the ecosystem's default directory does not
    read;
  - pre-commit hooks.

  Each gets one grouped pull request a week, only for releases at least
  seven days old. `.github/renovate.json` is removed and the mirror
  ships the new file (`tests/v2/test_dependabot_config.py`).
- **Defender deploy sends and compares the current Graph properties.**
  Graph deprecated `schedule.period`, `alertTemplate.category`,
  `mitreTechniques`, `impactedAssets`, `responseActions` and
  `scopeType` / `scopeNames` in favour of `frequency`, `tactics`,
  `entityMappings`, `automatedActions` and `deviceGroups`, and rejects a
  property it does not know.
  - A request carries one key per pair: the new key when it has content,
    otherwise the old key as written. A filled old value is never dropped
    for an empty new one (`contentops/defender/rule_shape.py`).
  - "Changed or not" and the check after a write compare field by field
    (`contentops/defender/rule_compare.py`) instead of hashing seven
    paths. An edit to the description, tactics, entity mappings,
    automated actions, scope, custom details, recommended actions or
    lookback is now deployed; it used to be reported as "no change".
  - After an update, a field the update did not set out to change must be
    the same before and after, or the deploy reports a mismatch that
    names the field. Messages name fields, never values.
  - A dry run reads each selected Defender rule through a client that
    cannot write and reports "no change", "would update (fields)" or
    "would create", followed by one line of totals.
  - A file that is empty where the tenant holds a value is reported and
    left as it is: which empty form clears a field is not documented.
    An update sends the tenant's own value back for such a field, so an
    empty scope, description or action list in a file can never clear
    what the tenant holds.
  - Coverage, the Navigator layer and lint rules PAYLOAD003 / PAYLOAD006
    read the same key deploy sends. New warning `PAYLOAD015` lists the
    deprecated keys a rule still carries.
  - `contentops new defender_custom_detection` scaffolds the current
    properties.

- **Lint policy rules KQL101, KQLOVERRIDE001 and KQL010 are warnings.**
  All three used to emit `error` and therefore failed the default
  `validate` gate; a deployment fork's first collect snapshot showed
  that each shape exists in healthy production tenants. `KQL101`
  (`| take` / `| limit`) is a tuning choice, not a defect, and now
  warns for every envelope status instead of erroring on production.
  `KQLOVERRIDE001` fired on any `{{…}}` token, including Sentinel
  template tokens such as `{{StartTimeISO}}`; the apply-time resolver
  only substitutes exact `{{folder/file.yml}}` placeholders and passes
  everything else to the service unchanged, so the finding is
  advisory. `KQL010` (`cluster()` / `workspace()`) flags a
  cross-workspace read that Sentinel supports (up to 20 workspaces per
  query, alerts only in the home workspace, cross-tenant rules
  auto-disable on lost access); the message now carries those caveats
  and the portability / data-scope concern instead of blocking.
  `contentops lint --fail-on-warn` still turns all three into a gate.

- **Payload models no longer cap query length.** `SentinelScheduledPayload`,
  `SentinelNRTPayload` and `DefenderQueryCondition` used to reject a
  query longer than 10,000 characters as a validation error, which made
  `contentops plan` exit 1 for the whole tree (and `cli-smoke` fail on
  every PR) as soon as one such rule was present. Rules collected back
  from live tenants exceed that figure and the ARM / Graph APIs accept
  and run them, so the models now only require a non-empty Sentinel
  query; the length moved to the new KQL009 lint warning.

- **Conformance L4 accepts both OIDC subject formats; L7 understands
  rulesets.** GitHub repositories created after 2026-07-15 emit immutable
  subjects (`repo:<org>@<org-id>/<repo>@<repo-id>:...`) instead of the
  legacy `repo:<org>/<repo>:...`. L4's federated-credential row now
  compares subjects on the ID-stripped form, so either format on the App
  Registration satisfies either format in `federated_credential_subjects`
  (exact matches behave as before), and a missing subject's remediation
  quotes the ID-based form when the run knows the repository ids. L7,
  which only read the classic branch-protection API and therefore called
  a ruleset-protected `main` "unprotected", now reads the rules in effect
  on `main` when classic protection is absent: PASS when a ruleset
  requires every expected status check, FAIL naming the missing checks
  when it only requires a pull request or a workflow, FAIL as before when
  no rules exist, and WARN (never PASS) when the token cannot read
  rulesets. No configuration keys change.
- **`AUTO_PR_TOKEN` contract documented in full.** Resource owner = the
  organization, this repository only, Contents + Pull requests RW,
  Workflows RW only for branches that change workflow files, organization
  approval, owner / expiry / rotation, and an owner who is not the sole
  code owner of automation-written paths (authors cannot approve their
  own PRs). Troubleshooting rows added for `GH013` on direct push, PRs
  whose required workflows never start, `403 Write access to repository
  not granted`, unapprovable automation PRs, the CRLF `git stash pop`
  failure and the shared-identity conformance read leg. Mode A gains a
  one-time LF normalisation step; `CODEOWNERS` explains team ownership for
  automation-written paths. OIDC guidance now covers the ID-based subject
  format repositories created after 2026-07-15 emit, with a
  verify-the-emitted-claim checkpoint and a verified-on date. The
  schedule reference explains how to tell a policy skip from a broken
  cron.
- **KQL schema refresh runs weekly, not daily.** `kql-schemas-refresh.yml`
  now fires Mondays at 03:30 UTC (`30 3 * * 1`) instead of every day.
  Table schemas change rarely, and daily PRs created more review than
  the change was worth before supersede-close landed.
  `gh workflow run kql-schemas-refresh.yml`
  still refreshes on demand. Result: at most one schema PR a week.
- **Scheduled workflows are opt-in per deployment, not slug-edited.**
  Deployment forks previously had to edit workflow files to enable
  schedules, creating conflicts on upstream sync. The gate now also
  passes when the repo variable `CONTENTOPS_SCHEDULES` is `true`.
  Result: forks set one variable
  (`gh variable set CONTENTOPS_SCHEDULES --body true`), take upstream's
  workflow files verbatim, and syncs stop conflicting. Forks that leave
  it unset (the public mirror included) stay silent on cron, so this is
  a no-op for anyone who has not opted in. See
  [`github-actions-setup.md` §6](docs/operations/github-actions-setup.md#6-scheduled-workflows--opt-in-with-contentops_schedules).
- **Bot PRs supersede-close.** `kql-schemas-refresh.yml`, `collect.yml`
  and `upstream-watchers.yml` now close their own older open PRs (matched
  by branch prefix, branch deleted) right after the new one opens, the
  way `drift.yml` already did. Result: one open PR per kind instead of
  one per run.

- **ATT&CK coverage counts enabled production detections only.** The
  heatmap, gaps report, badge, Navigator layer, HTML/Markdown report,
  portfolio footer and unified report now share one coverage engine
  (`contentops/coverage/corpus.py`) and one scope: enabled detections
  with `status: production`; Sentinel hunting queries are excluded.
  `--include-non-production` and `--include-hunting` (on `coverage`,
  `navigator`, `report`, `portfolio`) widen it; disabled and deprecated
  rules never count. Each output states the scope it counts; the
  heatmap, the report and the Navigator layer also name the ATT&CK
  release (v19.2). Result: expect the headline numbers to drop to
  what is actually live, and every surface to show the same number.
- **Telemetry is matched by rule id; TP means closed TruePositive.**
  The telemetry query joined `SecurityAlert` / `SecurityIncident` to
  rules by display name, so a rule using `alertDisplayNameFormat` (or a
  renamed incident) looked silent, took the silence penalty in
  `portfolio --rank` and was flagged for retirement. Rows are now keyed
  by rule id, matched against the name the rule deploys under
  (`metadata.arm_name`, else the envelope id): incidents by
  `RelatedAnalyticRuleIds`; a Sentinel alert by the single related rule
  of its incident, else by the rule id in `AlertType`
  (`<workspace-guid>_<rule>`; Microsoft documents that field only as
  "taken from the rule ID"). A rule's telemetry is the sum of its
  rule-id and display-name rows -- each alert and incident sits in one
  row -- so a rule split across keys is not undercounted; the
  display-name join remains the fallback when none of the rule's own
  keys appear (`contentops/rule_keys.py`). TP was
  `incidents - FP`, crediting every open, benign or undetermined
  incident; it is now the count closed as TruePositive, with new
  `closed_tp_30d` / `closed_bp_30d` columns. Applies to `silent-rules`,
  `portfolio --with-telemetry`, `report --with-telemetry`, the
  `lifecycle promote` FP-rate gate, `tuning preview` and the alert
  health view. Result: rules with templated alert names get their real
  numbers; effectiveness scores drop where TPs were estimated.
- **A failed sign-in no longer switches identity.** When the configured
  credential failed, `get_credential()` silently fell back to another
  one (e.g. a developer's Azure CLI login). It now fails with the
  AADSTS code and the remedy; set `CONTENTOPS_AUTH_FALLBACK=1` to opt
  back in locally. Never in GitHub Actions. See
  [`authentication-setup.md`](docs/operations/authentication-setup.md).
- **Pull-request workflows hold fewer credentials.** `validate.yml` no
  longer requests an OIDC token or uses the `automation` environment
  (it never exchanged the token). `drift-pr`, `tuning-impact-preview`
  and `integration-deploy` only run for same-repository PRs (job-level
  guard). The trust model is documented in
  [`SECURITY.md`](SECURITY.md#ci-trust-model-for-pull-requests) and
  [`github-actions-setup.md`](docs/operations/github-actions-setup.md).

### Fixed

- **The gitleaks pre-commit hook scans the staged changes again.**
  Since the hook's bump to v8.30.1, its own entry runs
  `gitleaks git --pre-commit --redact --staged --verbose`; the extra
  `protect --staged` in our `args` was read as the repository path, so
  the hook scanned 0 bytes and passed every commit, a staged secret
  included. `args` now holds only `--config=.gitleaks.toml`, and a test
  keeps it to options. The CI secret scan was not affected.
- **Lint scope, custom rules and annotations: review follow-ups.**
  - A playbook counts as changed when the sidecar its `definitionFile`
    names changes, whatever the sidecar is called. A broken sidecar
    used to be hidden as "not shown" and pass.
  - A pipeline branch (`bot_branches`) stays one when git cannot
    compare with the base, so `scope: all` custom rules only inform
    there. The scope line now says "could not compare with REF".
  - Detection files in subfolders of a kind folder count when lint
    decides whether the base is a first import. A base with only
    nested files used to read as a first import, so errors passed.
  - `--custom-report` lists unchanged files' gaps with `--changed` and
    `--changed-since` too, matching its count per rule.
  - KQL line numbers are now lines of the YAML file, in the output,
    the run summary and the pull-request annotation. They used to
    count from the top of the query, so an annotation landed on the
    wrong line. `--strict` no longer reports KQL101 twice.
  - A `kinds:` entry that is not text (a list, a mapping) is
    `CUSTOM000` instead of a crash.
  - A key given twice in `config/lint_custom.yml` (a second `rules:`
    block pasted at the end) is `CUSTOM000`. YAML kept the last one,
    so the first block's rules were dropped without a word.
    `schema_version: true` or `1.0` is no longer read as `1`.
  - Changed files are read from git as they are: non-ASCII file names
    (git printed them quoted, and Windows decoded them in its code
    page or crashed; on Linux a name that is not UTF-8 is now named
    as Python names it, so it still matches), both ends of a rename (a move from `overrides/`
    into `detections/` now gets the full lint), and repository paths
    when lint runs from a subfolder. `plan` / `apply --changed-since`
    use the same list.
  - `lint --path detections/<kind>` no longer reads a library without
    that kind as a first import.
  - A custom finding marked "(not enforced here)" never fails a run,
    also with `--severity info`.
  - Finding text prints on one line, with `::` and `##[` broken up,
    so a rule id, message or file name cannot act as a GitHub workflow
    command in the job log (the annotations lint prints on purpose
    are unchanged); the run summary escapes `|` in table cells.
  - A repeated key inside a `<<:` merge, or a second `<<:` in one
    mapping, is `CUSTOM000` too; overriding a merged key is still fine.
  - `contentops doctor` runs the same path typo check as lint, so a
    rules file that fails lint no longer passes doctor.
  - Annotations respect GitHub's limit of 10 per level per step:
    errors first, then `ENVELOPE`, `KQL`, `CUSTOM` and `PAYLOAD`
    findings before `META`, plus one notice counting the rest. META
    warnings on files without a metadata block used to crowd a KQL
    warning out of the pull request diff.
  - Annotation paths are repository paths when lint runs from a
    subfolder; `--path` inside a kind folder (`detections/<kind>/team`)
    no longer reads as a first import; a Sentinel `kind` that is not
    text no longer stops the run; a custom rule can check a
    playbook's `payload.definitionFile`.
  - `validate.yml` compares a pull request with the event's base
    commit, not the moving tip of the base branch, so changes that land
    on the base after the PR event (or before a re-run) are not counted
    as part of the PR.
  - A playbook with a known sidecar is changed only when that sidecar
    or the envelope changes; the name-based guess (`<stem>.*`) is used
    only when the sidecars are unknown.
  - A file name that is not UTF-8 (Linux) no longer stops lint when it
    prints or writes the run summary; its bytes show as `\udcXX`.
  - A custom rule id may hold only letters, digits, `-`, `_` and `.`
    after `CUSTOM-` (`CUSTOM000` otherwise), and `contentops doctor`
    prints its rules-file problem on one line, so a rule id cannot
    act as a GitHub workflow command in the log.
- **A missing or null query now fails lint (KQL003).** An empty,
  whitespace-only or comment-only query was already KQL003, but a query
  field that was absent or `null` skipped every KQL rule: lint passed
  and only `plan` rejected the file with a schema error. Sentinel
  analytic kinds that carry no query (Fusion, MLBehaviorAnalytics,
  ThreatIntelligence, MicrosoftSecurityIncidentCreation) are exempt. A
  Sentinel analytic whose `payload` is not a mapping (`payload:` left
  empty, a list) no longer stops the whole lint run: its kind is
  unknown, so it is left to `plan`, as before this check.
- **Defender payload model follows the current Graph schema.** Graph
  deprecates `alertTemplate.impactedAssets` in favour of `entityMappings`
  and `schedule.period` in favour of `frequency`; the v1.0 resource types
  carry neither legacy field. A rule built with the current portal can
  have an empty `impactedAssets`, which the model rejected, and one
  invalid rule fails `contentops plan` for the whole repository. The
  model now (1) accepts a rule with at least one impacted asset **or**
  one populated entity mapping, and still rejects a rule with neither;
  (2) treats `frequency` as authoritative and checks it and `lookback`
  as ISO 8601 durations against the service limits — 5 minutes to 14
  days, or `PT0S` for a continuous rule, which takes no lookback; a
  lookback of at least the frequency and below 48 hours for a sub-hourly
  rule, at most 14 days below one day, at most 30 days otherwise — while
  the legacy `period` values are required only when `frequency` is
  absent; (3) ignores unknown properties at the top level and in
  `queryCondition` instead of rejecting them, so a property the service
  adds no longer fails validation. Required properties stay required.
  Pinned by `tests/test_models.py`.

- **Defender schedule and entity-mapping checks no longer let malformed
  values through.** Follow-up to the entry above. (1) A duration is read
  exactly as it would be sent: `P1DT` (a `T` with no time part), `P1W1D`
  (weeks combined with another unit), a value with padding or a trailing
  newline, non-ASCII digits and a number too large to be a duration are
  rejected instead of being read as something else. (2) A `frequency` or
  `lookback` that is a blank string is an error; only a missing key or
  `null` means "not set" (Graph returns a Duration as an ISO 8601 string
  or `null`). (3) A legacy `period` stands for its frequency, so the same
  `lookback` limits apply to a rule that has only `period`. (4) An OData
  annotation such as `@odata.type` inside an entity mapping is not a
  column, so a mapping with blank columns no longer counts as populated.
  Pinned by `tests/test_models.py`.

- **Defender deploy: the enabled state is part of the post-deploy
  check.** The content hash does not cover `status`, so a deploy that
  disabled (or enabled) a rule was reported as verified on the first
  read even when the rule still showed the old state. The read is now
  retried until both the content and the state match, and a state that
  never matches is reported as `post-apply status mismatch`. A body that
  sets no `status` leaves the remote state alone, as before. Pinned by
  `tests/v2/test_apply_verify_defender.py`.

- **`deploy.yml` passes only a verified commit as the `changed_since`
  baseline.** The step resolves the input in the checkout first (so
  `HEAD` and `HEAD~1` mean the checked-out history, not the remote's
  default branch), then fetches it by name and diffs against the fetched
  commit (a fetched branch or tag name does not become a local ref),
  then unshallows. A value that is still not a commit stops the step
  before anything is applied. `changed_paths` passes `--` to `git diff`,
  so a value that names a file or folder is an error instead of a quiet
  "nothing changed". Pinned by `tests/v2/test_workflow_hardening.py` and
  `tests/v2/test_git_diff.py`.

- **`drift.yml` closes older drift PRs only after the new one exists.**
  The supersede step ran before the new PR was opened, so the previous
  import was lost when opening failed, and a re-run closed the PR of its
  own earlier attempt. It now runs last, only when a PR number came back,
  and never selects that PR. It selects by repository and author as well
  as by branch prefix (a fork, or a person, can use a `drift/auto-`
  branch), looks at up to 1000 open PRs instead of 100, and skips an
  empty list: `gh pr close ""` closes the PR of the current branch.
  Where `AUTO_PR_TOKEN` is set, the token's account is resolved with
  `gh api user`; if that fails, only PRs opened by the Actions bot are
  closed. Pinned by `tests/v2/test_workflow_hardening.py`.

- **`production-promotion-check.yml` skips collect / drift PRs by head
  branch as well as head commit subject.** The gate only recognised a
  `chore(collect|drift):` head commit, so GitHub's *Update branch*
  button — which adds a `Merge branch 'main' into collect/...` head
  commit — made it run the `lifecycle.promotedAt` check over every
  collected rule and fail. A head branch of `collect/*` or
  `drift/auto-*` (passed through `env`, never expanded in `run:`)
  now skips the gate too, mirroring `deploy.yml`.

- **Stale workflow reference rows.** `workflows.md` described
  `coverage.yml` as a weekly cron with `contents: read`; it runs on PR +
  push to main + dispatch with `contents: write` and writes back on push.
  `feature-catalog.md` named the workflow `mitre-attack-coverage` (it is
  `MITRE ATT&CK coverage`) and lacked `report.yml` / `status-refresh.yml`
  rows. `deployment-conformance.md` said the weekly check runs 07:00 UTC
  (the cron is 05:00). `secret-scan.yml`'s comment dated the Node 20
  removal 2026-09-16; GitHub removed it on 2026-09-23. The Actions setup
  guide now lists the `reporting` environment that `coverage.yml` /
  `report.yml` use.
- **`secret-scan.yml` now actually passes the gitleaks licence.**
  `gitleaks-action` refuses to scan an organization-owned repo without
  a `GITLEAKS_LICENSE` key, and the workflow had the env line commented
  out, so every org fork failed with "missing gitleaks license" even
  with the secret set. The line is live (repo- or org-level secret),
  with a commented alternative that also accepts a repo Variable. The
  action is bumped to v3.0.0 (Node 24; v2 stops working on hosted
  runners after 2026-09-16). `.gitleaks.toml` gains a commented Mode A
  toggle that allowlists the deliberately committed `config/tenant.yml`;
  the Mode A docs and the Actions troubleshooting table point to it.

- **`silent-rules` left out the rules that never fired.** It printed the
  telemetry query's rows, and a rule with no alert and no incident has
  none, so the silent rules were the ones missing from the list. It now
  starts from the repo (`--path`, default `detections`): every enabled
  `sentinel_analytic` / `defender_custom_detection` rule whose status the
  `--role` workspace deploys (Defender rules for `prod` only, as `apply`
  does), with its counts summed over its rule keys, silent rules first
  and a `silent` column (no alert and no incident). The table prints 0
  instead of a blank cell. `--include-unmatched` appends telemetry no
  repo rule claimed (`source: workspace`). When no Defender rule matches,
  a note says their alerts reach SecurityAlert only through the Defender
  XDR connector. The JSON / CSV columns are now `silent, source, asset,
  id, status, rule_name`, the count columns and `rule_keys`.
  Result: a rule that never fired is listed as silent.
- **The FP rate counted open incidents.** The `lifecycle promote`
  `fp_rate_threshold` gate, the report and `portfolio --with-telemetry`
  divided incidents closed as FalsePositive by every incident in the
  window, open and Undetermined ones included, so a rule whose incidents
  were still open looked better than it was (3 FP and 7 open read 0.3
  and passed a 0.5 threshold). All three now use one definition,
  `closed_fp_rate`: FP ÷ incidents closed TP + FP + BP. With none closed
  the rate is undefined and the gate passes. The gate's detail shows the
  counts (`closed_fp=8 of 10 closed TP/FP/BP, 3 open or undetermined`).
  The report's alert-ledger path uses the same formula over classified
  alerts. `config/lifecycle.yml` no longer mentions a
  `--fp-rate-threshold` flag that never existed.
  Result: the FP rate is measured on incidents that have a verdict.
- **`explain` and the detection docs showed no ATT&CK tags for collected
  rules.** Both read tactics and techniques from `metadata` only, while a
  collected rule carries them in the payload (Sentinel `tactics` /
  `techniques` / `subTechniques`, Defender `mitreTechniques` and
  `category`). `explain` also printed them only beside a metadata
  severity. Both now use the coverage extractor, the one every coverage
  number uses, and list revoked (remapped), deprecated, unknown and
  malformed ids as notes; a malformed value is rendered as an inert code
  span. `explain` prints its own `ATT&CK:` line. Forks that commit
  `docs/detections/`: run `contentops detection-docs regenerate`.
  Result: `explain` and the docs show the same ATT&CK tags coverage counts.
- **`contentops lint` passed files that don't load.** A YAML file under
  the lint path that failed to load as an envelope (invalid YAML, an
  empty file, a missing `id` / `version` / `asset` / `status`, or a field
  that fails validation) was skipped without a word. `plan` and `apply`
  only echo "load error" and skip it too, so the file passed
  `validate.yml` and never deployed. Lint now reports it as
  `ENVELOPE001` (error) with the YAML line, the field and its error, or
  the missing key; `lint --asset` leaves a file of another valid kind to
  that kind's run.
  Result: a fork with a broken envelope fails `validate.yml` instead of
  silently not deploying it.
- **Rules with incidents but no alerts took the silence penalty.**
  `portfolio --rank` (and the report's effectiveness score) treated
  `alerts_30d == 0` as silent, so a rule with incidents in the window but
  no alerts of its own -- a Microsoft Security incident-creation rule,
  whose alerts belong to another product, or an incident updated in the
  window whose alert predates it -- lost 30 points as a retirement
  candidate. Silence now means no alerts and no incidents.
  Result: active incident-only rules no longer surface as retirement
  candidates.
- **"Closed" incident counts included reopened incidents.**
  `closed_tp_30d` / `closed_fp_30d` / `closed_bp_30d` counted an
  incident's classification without checking its status. Microsoft
  describes `Classification` as the value given when the incident was
  last closed, and it survives a reopen, so a reopened (`Active`) incident
  still counted as a closed TP / FP / BP in `portfolio --rank` scores, the
  report's TP / FP columns and the `lifecycle promote` FP-rate gate. The
  counts now also require the incident's latest status to be `Closed`.
  Result: only incidents that are closed count as closed.
- **Coverage numbers disagreed and over-counted.** Sentinel
  `subTechniques` were never read; a rule's techniques were listed under
  every tactic it claimed, and a Defender rule under every tactic of its
  technique (its alert category is now used); the gaps report counted
  per-tactic pairs (862 of 872) while the badge counted distinct
  techniques (222 + 475 sub-techniques); disabled rules and hunting
  queries counted; a rule whose metadata failed strict validation was
  skipped entirely; ids like `" T1082"` / `t1087` became junk keys and
  unknown ids were never reported for Sentinel. The Navigator repo
  layer read only `metadata.techniques`, keyed rules by the first line
  of the description, fetched one page of deployed rules and declared
  ATT&CK v14. All fixed; data-quality problems (invalid, unknown,
  revoked, deprecated ids, techniques outside the rule's tactics) are
  reported in the coverage output. Result: one covered set behind every
  number; check the new diagnostics section for rules to clean up.
- **Revoked ATT&CK ids were dropped silently.** ATT&CK v19.2 revoked
  T1562 (Impair Defenses) and 148 more ids. The bundled matrix now
  records `attack_version`, every revoked → replacement mapping
  (chains resolved) and the deprecated ids; revoked ids are counted as
  their replacement and reported. Report snapshots record the ATT&CK
  version and coverage scope, and a delta across a change in either is
  marked not comparable instead of showing a fake jump.
- **`SecurityAlert` rows counted once per status change.** Alerts are now
  de-duplicated per `SystemAlertId` before counting, in the telemetry
  and the tuning-impact queries.
- **`--out-badge` was ignored with `--gaps`, `--d3fend` and
  `--by-source`**, and `--by-source --format both` overwrote
  `coverage.md`. The badge is written in every mode; each mode has its
  own default file names.
- **HTML report headline.** The TL;DR called every production-status
  rule "active" (disabled rules and hunting queries included) next to a
  coverage % computed over a different set, and "reviewed in the last
  90 days" divided by the rules that had a review date, so never-reviewed
  rules dropped out; a future date counted as fresh. It now names the
  scope ("N enabled production detections (hunting queries excluded)
  cover X%") and computes review freshness over all rules.
- **Template-link fix wrote `alertRuleTemplateName: null` into every
  custom rule.** ARM returns the field as `null` on rules not built from
  a template; keeping the link now also kept the null, which added a
  meaningless line to collected rules and re-flagged them as changed in
  drift. Empty values are dropped; a real link is kept.
  Result: drift after the template-link fix only touches the rules that
  are actually template-bound.
- **Sentinel analytics lost their Content Hub template link.** For
  Scheduled, NRT and MicrosoftSecurityIncidentCreation rules,
  `collect` / `drift` dropped `alertRuleTemplateName` and
  `templateVersion` from the YAML (the code wrongly treated them as
  server-side audit fields), so the next deploy re-saved the rule
  without its template link and the portal stopped offering Content Hub
  updates for it. Both fields now round-trip. A second bug hid behind
  it: apply strips `displayName`
  from template-bound bodies (the template owns it) but the verify hash
  still included it, so every template-bound rule reported
  `verified=False`. The hash for those rules now uses the template name
  in place of `displayName`, on both the sent and the read-back side;
  Fusion, MLBehaviorAnalytics and ThreatIntelligence are unchanged.
  Existing YAML for template-bound rules shows as "changed" once on the
  next `drift` / `collect` while the two fields are re-added — expected,
  and a one-time event. Result: template-bound rules keep their link
  and verify cleanly.
- **The durable state branch was never pushed, so the status page
  showed every rule as `unmanaged`.** apply / prune / rollback /
  retry-failed write `state/<env>/state.json` and `state sync push`
  pushes that file, but the workflows gated the push on the
  env-less `state/state.json`, which nothing writes — so the push was
  always skipped. `status-refresh.yml` never pulled state either, and
  `status` read `state/state.json` by default. The workflows now gate
  on `state/*/state.json`, `status-refresh.yml` pulls the state branch
  first, and `status deployments` / `status all` default `--env` to
  tenant.yml's `name` like `state sync` does. `state sync push` also
  exits 1 when the network push fails (it used to report
  `pushed_remote=False` and exit 0) and falls back to a bot committer
  identity on runners with no git identity. `undeployed-rules` uses the
  same default as `status`. The integration lane
  (`promote-to-integration.yml`) deliberately still does not push: state
  is keyed by tenant name, not role, so on a single-tenant.yml
  deployment it would mark integration-only rules managed in prod.
  Result: state advances
  after every deploy and the status page reflects it; run
  `state adopt` once to backfill rules deployed before the fix.
- **FP-rate and incident counts were computed over incident rows, not
  incidents.** `SecurityIncident` logs one row per incident update
  (assignment, comment, closure), and the shared telemetry query
  counted raw rows: `incidents_30d` (the FP-rate denominator) was
  inflated by every update, and a false-positive incident counted once
  per row carrying that classification. The query behind `silent-rules`,
  `portfolio --with-telemetry` and the `lifecycle promote`
  `fp_rate_threshold` gate — and the incident count in `tuning preview`
  — now dedupes to the latest row per `IncidentNumber` first, the same
  `arg_max` pattern the alert-join query already used. Result: expect
  FP-rate, incident counts and portfolio numbers to change after
  upgrading — they now count each incident once and are correct; a gate
  verdict near the threshold may flip.
- **`collect` reported success when an asset kind failed to list, and
  `--clear` could wipe that kind.** A handler whose listing raised (a
  403 on one kind, a Graph outage) was printed as a warning and collect
  exited 0, so `collect.yml` opened a PR from a partial snapshot. With
  `--clear` it was worse: local YAML was deleted *before* listing, so
  the failing kind's files were wiped with nothing to replace them.
  Collect now lists first, clears only the kinds that listed
  successfully (which also keeps `--clear --asset K` to kind K), writes
  what it collected, and exits 2 if any kind failed — matching
  `contentops drift`. Result: a failed kind fails the job and its local
  files survive.
- **`lifecycle promote` passed its workspace gates when it could not
  authenticate.** A failed credential, token or workspace-id lookup was
  caught and reported as an `info:` line, leaving `live_test_pass` and
  `fp_rate_threshold` deferred, and `all_passed()` counts deferred gates
  as passed — so an expired `az login` promoted rules to `production`
  with neither gate run. A failed lookup now fails both gates with the
  error as the reason; deferral is reserved for an explicit
  `--no-workspace-query`, which behaves as before. Result: promote exits
  non-zero and writes nothing unless the gates actually ran or the
  operator opted out (or used `--force`).
- **`rollback` bypassed apply's safety gates.** Rollback replayed the
  YAML at the target SHA straight into the handlers: it never checked
  tenant.yml `writeAllowed`, never ran the env-status filter, and PUT
  `{{...}}` snippet placeholders verbatim instead of resolving them from
  `overrides/`. It also read the `localCustomization` lock from the copy
  materialised at that SHA, so a rule locked since then was overwritten.
  Rollback now reuses apply's helpers for the write gate, the env-status
  and disabled-engine filters, and per-asset snippet substitution (plan
  and apply), and reads the lock from the current checkout. Dry-run
  still previews a write-locked workspace. Result: a rollback can only do
  what an `apply` of the same YAML would be allowed to do.
- **Defender apply could create duplicate custom detections.** Apply
  matched live rules by `displayName` only and ignored the Graph id
  collect records in `metadata.arm_name`, so editing a rule's
  `displayName` in YAML POSTed a second rule beside the original. Two
  YAMLs sharing a `displayName` both POSTed in the same run, because the
  name map was not updated after the first create. And the create POST
  went through the shared retry loop, so a 5xx or read timeout after
  Graph had already committed the rule replayed it. Apply now matches by
  `arm_name` first (when that rule still exists), falls back to
  `displayName`, records each created or renamed rule for the rest of the
  run, and `create_rule` retries only faults that prove the request was
  not processed (429, connection never established); GET, PATCH and
  DELETE keep the full retry policy. Result: a rename PATCHes the rule in
  place and one YAML never yields two live rules.
- **`collect` duplicated rules renamed in the portal.** Collect matched
  local files by the slug-derived `id` only, while `drift` matched by
  ARM name first. A portal rename changes the slug, so collect classified
  the rule as new and wrote a second file pointing at the same live rule.
  Collect now uses drift's lookup — ARM name
  / Graph id first, then `id` — so a rename is a change to the existing
  file.
- **Portal renames changed a rule's `id` but not its file name.** Handlers
  derive `id` from the displayName, so renaming a rule in the portal made
  the drift re-import write a new `id` into the existing file (matched by
  ARM name), leaving `id` != file name after a prefix rename. The
  re-import now keeps the local `id`; the rename still
  lands through `displayName`.
- **Drift PRs with portal edits always failed the version-bump gate.**
  A drift re-import kept the operator's `version` (so it never rolls
  back a bump), but `check_version_bump.py` refuses a content change
  under an unchanged version — so every drift PR carrying a real portal
  edit went red. The re-import now patch-bumps (`1.0.6` -> `1.0.7`) when
  the envelope actually changed, using the same comparison as the gate
  (parsed YAML, `version` set aside); cosmetic-only re-imports keep the
  version. Result: drift PRs pass validation without hand-bumping.
- **Deploys that select no assets went red.** A push to `main` touching
  only detection READMEs, samples or templates triggers `deploy.yml`;
  `apply --changed-since` then selects 0 assets and returned before
  writing `--json-report`, so the post-deploy smoke step read the missing
  `apply-report.json` as "apply did not run to completion" and failed the
  run. `apply` now writes an empty report on that path. Result: docs-only
  pushes deploy nothing and stay green.
- **Defender custom detections: `status` and `description` (Graph removed
  `isEnabled` on 2026-10-01).** Graph beta replaced `isEnabled` with a
  `status` enum (`enabled` / `disabled` / `autoDisabled`) and added an
  authorable `description`. Collect copied both into YAML and the strict
  `DefenderPayload` rejected them, so every drift PR touching a Defender
  rule failed with `Extra inputs are not permitted`. The model now accepts
  both, apply sends `status` (never the removed `isEnabled`), deprecated
  envelopes deploy as `status: disabled`, and `autoDisabled` is left
  alone on apply so re-enabling stays a deliberate edit. Legacy
  `isEnabled` YAML still validates and is translated on the way out;
  `description` joins the verify hash only when authored, so older YAML
  keeps verifying against rules with a portal description. Result: drift
  PRs validate again and Defender deploys keep working past the API
  change. Shared logic lives in `contentops/defender/rule_status.py`.
- **Failure alerts filed on the wrong repo.** In a job that adds an
  `upstream` git remote, `gh` resolves `upstream` first, so
  `notify-workflow-failure` searched, labelled and opened its issue on
  `SecM8/ContentOps` and failed with `could not add label:
  'pipeline-alert' not found`. The action now pins
  `GH_REPO: ${{ github.repository }}`, reports label errors as warnings
  instead of discarding them, and retries the issue unlabelled rather
  than losing the alert.
- **`alerts sync --date <old date>` deleted its own export.** The
  retention prune ran after the export and removed any explicitly
  requested day older than `ledgerRetentionDays`. Requested dates are
  now exempt from the prune in that run. The matching test used a
  hard-coded date and started failing once that date aged out of the
  window; it is now relative to today.
- **`deploy.yml` post-deploy verify ran on dry runs.** The step compared
  the boolean `inputs.dry_run` with the string `'true'`, which is always
  unequal. It now uses `!inputs.dry_run`.
- **`test_render_uses_repo_relative_paths` failed on real deployment
  content.** It asserted that no `C:` appeared anywhere in a rendered
  detection page, which trips on KQL such as
  `@"C:\Program Files\..."`. It now checks only the `source` row, which
  is what it is meant to guard.
- **Defender custom detections: no-op unchanged rules instead of force-PATCHing.**
  `apply()` used to PATCH every existing Defender rule on every deploy. With no
  `state/` branch (the deployment-fork norm) that re-pushes all rules, and
  Microsoft's tightened beta `detectionRules` save-validator now 400s the
  *re-save* of rules that run fine but use patterns like `invoke FileProfile()`
  (the query is unchanged; only the API got stricter). The handler now GETs the
  live rule and compares with the same canonicalisation the post-apply verify
  uses (`_strip_server_fields` + `_HASHED_FIELDS`); if content **and** enabled
  state match, it returns `NOOP` and skips the push. Result: collected,
  unchanged rules are never re-pushed (no 400), deploys are idempotent, and
  beta-API writes drop sharply. Enable/disable still pushes (`isEnabled` is not
  in the content hash, so it is checked explicitly).

### Security

- **Resource names are validated before they reach an ARM or Graph URL.**
  `arm_name`, watchlist and Defender rule ids were interpolated into
  request paths unchecked, so a crafted `metadata.arm_name` (`..`, `/`,
  `?`, `#`, `%`) could address a different resource. Path segments now go
  through `contentops/utils/url_path.py` (deny-list + percent-encoding),
  and pagination refuses a `nextLink` on another origin, which keeps the
  bearer token on the API it was issued for.
- **A committed `config/tenant.yml` can no longer silently override the
  CI secret.** `scripts/materialise_tenant_config.py` (used by
  `pipeline-setup`, `integration-deploy.yml`, `e2e-capability-tests.yml`)
  fails the job when the file and `TENANT_CONFIG_YAML` are both present
  and differ; Mode A (file only) is unchanged. It never prints either.
- **`emergency-disable.yml` passes the rule id through the environment**
  instead of interpolating `${{ inputs.rule_id }}` into the script.
- **Audit-trail integrity wording.** `SECURITY.md` and
  `docs/reference/audit-trail.md` now say how to compare a chain's head
  hash with the Sigstore-attested head that `deploy.yml` already
  publishes; the hash chain on its own detects edits, not a chain
  recomputed from a tampered state.

## [1.0.0] - 2026-06-16

First production release. The package version moves from `0.1.0` to `1.0.0`
now that the pipeline runs against production tenants. From here, the public
CLI surface, `tenant.yml` schema, asset taxonomy, and audit format follow
[Semantic Versioning](https://semver.org/): breaking changes bump the major
and ship with a migration note in this file. The accumulated changes below
are the 1.0.0 baseline.

### Security

- **Detection-inventory report telemetry removed from the public mirror.**
  `reports/latest.*` was in the public-mirror sync allowlist, so the
  detailed report, which carries live per-detection operational telemetry
  (display names, alert/incident counts, TP/FP %, MTTR), was being
  published to `SecM8/ContentOps`. The sync allowlist now ships **only**
  `reports/badge.json` (an anonymous coverage % that still feeds the README
  badge), and `public-sync.yml`'s forbidden-paths check asserts
  `reports/unified.html` + `reports/*-findings.md` never reach the mirror,
  so the next `public-sync` drops the telemetry from the mirror tree. The
  **mirror allowlist is the boundary**: reports themselves remain normal
  versioned content (not gitignored), so a private deployment keeps a
  durable posture history; only the one-way public sync is filtered. Note:
  dropping the files from the mirror stops future exposure, but they remain
  in git **history** on any repo they were already pushed to; a history
  rewrite is required to purge them there.
- **Tenant config moved out of git.** The committed `config/tenant.yml`
  carrying real Azure tenant + subscription GUIDs was deleted from the
  working tree and gitignored. CI workflows now materialise it at job
  start from a `TENANT_CONFIG_YAML` repository secret. Local developers
  copy `config/tenant.yml.example` and fill in their own values. See
  `SECURITY.md` for the rotation history.
- **gitleaks gate** added (`.github/workflows/secret-scan.yml` +
  `.gitleaks.toml` + `.pre-commit-config.yaml`). Push, PR, and nightly
  scans plus a local pre-commit hook. The historical leaked GUIDs are
  pinned to specific commit SHAs in the allowlist so old commits do
  not break CI; new commits cannot reintroduce them.
- **DCO sign-off enforcement** via `.github/workflows/dco.yml`. Every
  commit in a PR must carry a `Signed-off-by:` trailer.

### Added

- **Committed report history + `reports.retentionDays` retention.**
  `reports/` is normal versioned content (no longer gitignored), so
  `report.yml` commits the regenerated detection-inventory report on
  push-to-main — a deployment gets a durable, diffable posture history out
  of the box. The new optional `reports:` block in `tenant.yml`
  (`retentionDays`, default 365, range 0..3650; 0 disables) bounds the
  committed dated snapshots: `contentops report` prunes
  `reports/<YYYY-MM-DD>.{html,json}` older than the window each run (CLI
  override `--retention-days`; `report.yml` materialises `tenant.yml` from
  `TENANT_CONFIG_YAML` so the prune fires in CI). Per-detection telemetry
  is kept off the public mirror by the sync allowlist, not gitignore (see
  the Security note above). `config/tenant.yml.example` now documents the
  `alerts:` retention settings (`ledgerRetentionDays` / `rollupRetentionDays`
  + lookbacks) and the new `reports:` block, which the template previously
  omitted. Guide: `docs/operations/durable-reports.md`.
- **`AUTO_PR_TOKEN` escape hatch for org-blocked PR creation.** Org
  policies commonly disable "Allow GitHub Actions to create and approve
  pull requests", which kills all seven PR-opening workflows (`collect`,
  `drift`, `kql-schemas-refresh`, `attack-matrix-refresh`,
  `upstream-watchers`, `lock-unlock`, `emergency-disable`) at the PR
  step. Those workflows now accept an optional `AUTO_PR_TOKEN` secret
  (fine-grained PAT, Contents + Pull requests RW, this repo only) and
  fall back to the built-in `GITHUB_TOKEN` when it's unset — zero
  behaviour change for repos where the toggle is on. Side benefit:
  PAT-opened PRs trigger `on: pull_request` CI, which
  `GITHUB_TOKEN`-opened PRs never do. Documented in the
  `github-actions-setup.md` secrets table + troubleshooting matrix and
  the operationalization-paths org gotcha callout.
- **`identity_mode: single` in `.contentops-conformance.yml`** — first-class
  support for single-App-Registration deployments. The conformance `read`
  leg previously hard-coded least-privilege expectations (require
  `CustomDetection.Read.All`, forbid `ReadWrite.All`, expect no Sentinel
  write), so forks running one shared App Reg for every environment —
  a second App Reg can take months of procurement — failed the weekly
  read leg with no supported way to declare their posture. With
  `identity_mode: single` the read leg keeps verifying the `automation`
  environment's federated credential, RBAC reach, and functional reads,
  but applies the shared-identity grant expectations; the report header
  records `identity=read (single-app)`. Default remains `split` (strict);
  unrecognised values fall back to `split` with a visible warning.
  Documented in `deployment-conformance.md` with the accepted trade-off
  and compensating safeguards spelled out.
- `docs/operations/operationalization-paths.md` — decision guide for
  standing the pipeline up: the five operationalization decisions
  (repo topology, execution model A/B/C, identity, tenant-config
  mode, workspace topology), a workflow maturity ladder (which of
  the GitHub Actions workflows to enable at each stage), and a
  read-only validation matrix per path. Linked from `README.md` and
  the Operator Guide doc index.
- `LICENSE` (Apache 2.0).
- `NOTICE` (copyright + attribution-appreciated guidance).
- `TRADEMARK.md` (policy for the `ContentOps` and `SecM8` marks).
- `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1 by reference).
- `CONTRIBUTORS.md`, `MAINTAINERS.md`.
- `.github/ISSUE_TEMPLATE/` (bug + feature + config).
- `scripts/add_spdx_headers.py` plus SPDX headers on every Python file
  in `pipeline/`, `scripts/`, and `tests/`.

### Fixed

- **`alerts-report` backfill no longer times out.** The time-sliced
  `alerts_v2` fetch makes ~350 throttled requests for a busy 30-day tenant,
  so the fetch + export ran past the job's 15-minute `timeout-minutes` and
  got cancelled mid-run (≈ day 24 of 30, leaving the ledger unwritten). The
  ceiling is raised to 30 minutes — free for the daily cron, which is one
  day and finishes in ~2 min. Operators who want to shrink the slice count
  (and the throttling) can raise the `alerts_v2` `$top` page size from its
  proven-safe default of 500 via the new `CONTENTOPS_ALERTS_PAGE_SIZE`
  Variable, after confirming their tenant's alert total is unchanged (per
  Microsoft's paging guidance an over-large `$top` can be silently capped to
  the API maximum, which would break the time-slice truncation signal — so
  the default stays at the empirically-verified 500 and a higher value is
  opt-in per fork). Wired into `alerts-report.yml`.
- **Graph ↔ Sentinel alert correlation fixed (de-dup / double-count).**
  The same Defender alert lands in both Graph `alerts_v2` (keyed by `id` /
  `providerAlertId`) and the Sentinel `SecurityAlert` table (keyed by
  `VendorOriginalId`), but the merge joined Graph `providerAlertId` against
  Sentinel `SystemAlertId` — a Log-Analytics-internal hash that never equals
  the Graph id. So **every** cross-source alert fell through as
  `0 merged`, was kept twice (Graph-only + Sentinel-only), and the
  Graph→Sentinel MITRE/evidence enrichment matched nothing (`0/N enriched`).
  Harmless while Graph capped at 500; once the paging fix surfaced the full
  ~50k, daily totals inflated ~1.8×. The KQL projection now selects
  `VendorOriginalId`, `from_kql_row` maps it to `provider_alert_id`, and both
  join sites (`merge_alerts`, `enrich_from_graph`) correlate on the vendor's
  original alert id via a shared `_correlation_keys` helper that tries every
  candidate field. A run that still finds zero matches logs a one-line sample
  of both sides' ids so the right key is obvious from the log.
- **Alert sync no longer truncates Graph `alerts_v2` at 500.** The
  enrichment fetch pulled the whole window in one `GET /alerts_v2?$top=500`
  and relied on `@odata.nextLink` to page — but alerts_v2 silently stops
  emitting the continuation token past the first page on large result
  sets, so a 30-day backfill returned exactly 500 alerts, all landing on
  day one (every later day showed `0 from Graph`). The daily cron hid it
  because a single day usually fit under 500. `list_graph_alerts_windowed`
  now paginates by **time** instead of the continuation token — the
  technique UAL/Defender harvesting tools use to beat per-window result
  caps: fetch a slice as one page, and if it comes back full at the cap,
  halve the window and recurse down to a 15-minute floor. `$top` stays at
  the empirically-observed page cap (500) so the "full page = truncated"
  signal can't be fooled by the API ignoring a larger value; a slice still
  saturated at the floor logs a loud WARNING naming the window. Verified
  against a simulated 30-day × 2000/day tenant (60,000 alerts recovered in
  255 slices, zero loss).
- **Automated PRs now carry a DCO sign-off.** The shared `auto-pr`
  composite action passes `signoff: true` to
  `peter-evans/create-pull-request`, so `collect` / `drift` /
  `kql-schemas-refresh` / `attack-matrix-refresh` / `upstream-watchers`
  / `lock-unlock` commits land with a `Signed-off-by` trailer. Until
  now these PRs leaned on the `dco.yml` PR-author bypass, which only
  matches bot logins — fine while PRs were opened by `GITHUB_TOKEN`
  (those never trigger `pull_request` CI, so `dco` never ran). The
  moment a PR is opened with `AUTO_PR_TOKEN`, it is authored by the PAT
  owner (a real account, not bypassed), `dco` runs, and the missing
  trailer fails it. `dco.yml` treats a present-but-author-mismatched
  trailer as a non-fatal warning, so the sign-off turns the check green.
- **First `collect` of a brownfield tenant no longer red-walls the
  promotion gate.** `production-promotion-check.yml` carries a skip for
  `chore(collect|drift):` commits — collected content mirrors
  already-promoted tenant rules, not new human promotions — but the
  skip read `git log -1` on the synthetic merge commit that
  `actions/checkout` produces for `pull_request` events, whose subject
  is `Merge <sha> into <sha>` and never matches the regex. The skip
  therefore never fired; it stayed invisible only because collect PRs
  never triggered `pull_request` CI until the `AUTO_PR_TOKEN` path
  arrived. The gate now reads the PR head-commit subject via
  `$HEAD_SHA`. Without the fix, importing an existing tenant's N
  production rules failed the gate on all N at once.
- **e2e capability matrix: mocked mode is now hermetic.** Token
  acquisition goes over `requests` (azure-identity/MSAL), which respx
  cannot intercept, so the mocked leg's synthetic `AZURE_CLIENT_SECRET`
  drove a real AAD request, failed, fell back to a credential-less
  `DefaultAzureCredential`, and every Azure-touching command died at
  the auth flow before a single mocked route was exercised. Lenient
  `expect_exit` values masked the degradation until prune's
  fail-closed blind guard (#349) turned it into a hard
  `prune.dry_run` failure on every PR touching the CLI surface. The
  e2e conftest now pre-seeds `contentops.utils.auth`'s credential
  cache with an `AccessToken`-shaped fake in offline + mocked modes,
  so the matrix actually flows through the respx routes + in-memory
  stores (51/51 PASS, and the mocked leg drops from ~60 s to ~2 s —
  the old runtime was credential-chain timeouts).
- **`dco.yml` no longer fails fork upstream-sync PRs.** Commits authored
  by the upstream mirror account arrive on downstream sync branches
  (via the one-time `--allow-unrelated-histories` stitch) without
  `Signed-off-by` trailers — they never passed through the fork's DCO
  gate. The per-commit loop now skips upstream-mirror-authored commits,
  mirroring the existing PR-author bypass for Dependabot/Renovate. The
  rebase the failure hint used to suggest (`git rebase --signoff`) is
  destructive on a sync branch: it rewrites the stitch merge.

### Changed

- **Source/deployment split — tenant detections belong in deployment
  repositories.** The source ships templates, samples, per-kind
  READMEs, and an empty `drift_suppressions.yml`, but no tenant
  detection YAMLs. Detection paths are not gitignored, so deployment
  repositories can track their own content normally; the public mirror
  filters tenant-specific content through its allowlist and
  forbidden-path checks.
- **Fork-sync documentation hardened from a real downstream
  onboarding:**
  - `docs/operations/upstream-sync.md` gained §4 "One-time stitch —
    fork with unrelated history": the
    `git merge --signoff --allow-unrelated-histories -X theirs`
    procedure, the true-merge-commit requirement (squash/rebase
    destroys the stitch), the DCO interaction, and the post-stitch
    routine-merge loop. The README's upstream-pull section now lists
    it as the fourth sync workflow.
  - `docs/operations/github-actions-setup.md` gained §6 "Scheduled
    workflows — re-point the repo-slug gate" (eleven workflows gate
    cron runs on the operator slug and silently no-op on forks), a
    fork caveat on the "Require linear history" branch-protection
    recommendation, and two new troubleshooting rows (silent
    schedules, DCO failures on sync PRs). Cross-linked from
    `workflow-schedule.md`, the operationalization-paths maturity
    ladder, and the `dco.yml` row in `workflows.md`.
- `docs/reference/workflows.md` re-aligned with the actual workflow
  inventory: ten previously undocumented workflows added to the index
  (`alerts-report`, `attack-matrix-refresh`, `kql-schemas-refresh`,
  `references-check`, `report`, `rollback`, `spelling`,
  `status-refresh`, `tuning-impact-preview`, `upstream-watchers`),
  the stale "26 workflows" / "33 workflows" counts dropped from the
  index and the Operator Guide, and the category map updated
  (`rollback` is a real workflow now, not CLI-only). The generated
  catalog remains the authoritative list.
- **Lint policy revision: production-status no longer auto-escalates
  META002-005.** Severity for the four authoring-metadata rules
  (`metadata.description`, `metadata.attackDescription`,
  `metadata.references`, `metadata.falsePositives`) is now controlled
  solely by `tenant.policy.scaffoldStrict`. The earlier override —
  which forced these to `error` on any envelope with
  `status: production` regardless of the tenant policy — was removed
  so a tenant carrying a backlog of collected-but-not-yet-enriched
  production rules can drain it incrementally without every PR going
  red. Operators who want the strict gate set
  `policy.scaffoldStrict: true` in `config/tenant.yml`. Metadata gaps
  vary by deployment and require human authoring; see
  `docs/reference/gap-assessment.md`.
- `contentops/config.py` raises a helpful `FileNotFoundError` when
  `config/tenant.yml` is missing, pointing at the `.example` template
  and the CI secret.
- `.github/actions/pipeline-setup/action.yml` materialises
  `config/tenant.yml` from the `tenant-config-yaml` input (wired to
  `${{ secrets.TENANT_CONFIG_YAML }}` by callers). Affected callers:
  `deploy.yml`, `drift.yml`, `collect.yml`, `prune.yml`,
  `retry-failed.yml`, `integration.yml`, `silent-rules.yml`,
  `integration-deploy.yml`, `promote-to-integration.yml`.
- `CONTRIBUTING.md` documents the DCO sign-off, the tenant config
  template, and the pre-commit hook setup.

---

## Pre-0.1.0 — historical

The repository carries substantial history under the project's
former name `SIEMContent`. Highlights from the most recent ~50
merges, kept as a coarse reference for downstream readers:

- **Coverage**: derive MITRE coverage from payload (not metadata-only);
  accept ARM-only tactics (PreAttack + ICS/OT). _(PR #153)_
- **Catalog**: code-driven catalog generator + CI drift gate. _(eace16e)_
- **Phase 8** — explicit workspace inputs on `deploy` +
  `integration-deploy`. _(PR #149/150)_
- **Phase 7** — CI quality-gate refinement (smoke tests, pytest-xdist,
  actionlint pinning). _(PR #148)_
- **Phase 6** — KQL lint audit + refresh; `KQL101` (no `| take` /
  `| limit`) ships under `--strict`. _(PR #144)_
- **Sentinel ARM normalization** — `sentinel-roundtrip-diff` diagnostic
  + per-handler `_strip_server_fields`. _(PR #142)_
- **Workspace snippet substitution** — per-workspace KQL overrides.
  _(PR #136/140)_
- **Optional engine gating** — symmetric Sentinel + Defender gating
  from `tenant.yml`. _(PR #134)_
- **Config CLI** — `contentops config validate` /
  `contentops config list-workspaces` + `plan --role/--workspace`.
  _(PR #133)_
- **Asset taxonomy reduction** — six detection-engineering essentials.
  _(PR #129)_

For the full pre-0.1.0 history see `git log` or the GitHub releases
page. From 0.1.0 onwards, this file is the authoritative source.
