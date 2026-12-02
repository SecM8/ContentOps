# Custom lint rules

`contentops lint` runs the built-in rules (`ENVELOPE001`, `KQL*`,
`META*`, `PAYLOAD*`; see [feature-catalog.md](feature-catalog.md#lint-rules)).
A deployment can add its own checks in **`config/lint_custom.yml`**,
without writing code. The typical case is "every detection of this
kind needs a description in one of these fields".

Start from [`config/lint_custom.yml.example`](../../config/lint_custom.yml.example): `contentops doctor --fix` copies it to `config/lint_custom.yml` when you have none.
Your `config/lint_custom.yml` stays in your deployment: the public
mirror strips real `config/*.yml` files.

## A rule

```yaml
schema_version: 1
rules:
  - id: CUSTOM-DESC-DEFENDER
    kinds: [defender_custom_detection]
    any_of:
      - payload.description
      - payload.detectionAction.alertTemplate.description
      - metadata.description
    severity: warning
    scope: changed
    min_length: 20
    message: Add a description to the rule or to its alert.
```

| Key | Required | Meaning |
|---|---|---|
| `id` | yes | Starts with `CUSTOM-`, unique in the file. Shown on every finding. |
| `kinds` | yes | Asset kinds the rule applies to (`defender_custom_detection`, `sentinel_analytic`, …). |
| `any_of` | yes | Envelope field paths, starting with `payload.` or `metadata.`. The rule passes when **at least one** is filled. List one path to require that field. |
| `severity` | no | `error` (default), `warning` or `info`. |
| `scope` | no | `changed` (default) or `all`. See below. |
| `min_length` | no | Text shorter than this (after trimming) counts as empty. Lists and other values are not affected. |
| `message` | no | Text shown on the finding. The checked fields are always appended. |

**Filled** means:
- text that is not empty after trimming and is not a `TODO` scaffold placeholder;
- a non-empty list or mapping;
- any number or boolean.

A missing path or `null` is not filled.

## Error or warning

- **`error`:** `contentops lint` exits 1, so the `validate` check on the pull request goes red. Whether red also disables the merge button depends on whether `validate` is a required check in your branch protection.
- **`warning` and `info`:** the finding is printed and the run continues (unless lint runs with `--fail-on-warn`).

The shipped example reports a missing description as a `warning`. An empty or missing KQL query needs no custom rule: the built-in `KQL003` is always an error.

## What lint checks on a pull request

This applies to every lint rule, built-in and custom. `validate.yml` passes `--changed-since` the pull request's base commit (`github.event.pull_request.base.sha`, fixed for the run, so a base branch that moves on does not count as part of the PR), and lint picks one of two scopes:

| The pull request | Lint shows and enforces |
|---|---|
| A person's PR that changes **only detections** | The detections it adds, changes or renames. A playbook counts as changed when the sidecar its `definitionFile` names changes. Also, always: PAYLOAD007 and PAYLOAD009 (a change can break a file it does not touch), `CUSTOM000`, and custom rules with `scope: all`. Everything else is counted in one line: "Not shown: N findings (E errors) in M unchanged files". |
| A PR the pipeline opens (`bot_branches`: drift, collect, emergency-disable, lock) | **Everything**, as before. Built-in errors fail the run; custom findings are shown as `info` "not enforced here", also when git cannot compare with the base. |
| A PR that also changes something outside `detections/` (tool code, `config/`, `overrides/`, schemas) | **Everything**, as before, so you see what a rule or tool change does to the whole library. |
| No base ref: the nightly `lint-regression` on main, a plain `contentops lint` | **Everything**, as before. |

A pull request can only get greener than before this scope rule, never redder. The nightly `lint-regression` still lints everything and still fails, and notifies, on an error. That is where an error that lands on main through an import or a tool upgrade gets caught.

**First import.** When the base branch holds no detection files yet (no `.yml` under any kind folder, subfolders included; a new deployment importing its tenant for the first time), lint shows everything but fails only on a file that does not load (`ENVELOPE001`) or a broken rules file (`CUSTOM000`). Later imports fail on errors as usual. Start with the run summary (below).

### Custom rules and scope

- **`scope: changed`** (the default) is enforced on the detections a person changed.
- **`scope: all`** is enforced on every file, in every run except pipeline PRs.

Where a rule is not enforced, a failing detection still shows up in a full lint, as `info` with "(not enforced here)". Such a finding never fails the run, also with `--severity info`. So a full import shows every gap without failing on it, and so does a change to `config/lint_custom.yml`, which lets you see what a new field would flag.

### Run it locally

```bash
git fetch origin
contentops lint --changed
```

`--changed` runs the pull request's check: it compares with the point where your branch left its base (`origin/$GITHUB_BASE_REF`, else `origin/HEAD`, else `origin/main`), so changes on main since you branched do not count. Untracked files outside `detections/` (local scratch files) are ignored; a new detection you have not `git add`ed yet counts. `contentops lint` without options lints everything, as before.

### Pull requests the pipeline opens

The pipeline opens its own pull requests:
- **`drift/auto-*`** and **`collect/*`** import from the tenant;
- **`emergency-disable/*`** and **`lock/*`** flip a rule's status in a hurry.

Lint reads the branch from `GITHUB_HEAD_REF`, which Actions sets on pull request jobs, or from `--pr-branch`. Change the list with `bot_branches` (`[]` treats every branch as a person's). The old name `skip_branches` is still read.

```yaml
bot_branches: [drift/, collect/, emergency-disable/, lock/]
```

## Run summary

Inside GitHub Actions, lint appends a summary to the run page (`$GITHUB_STEP_SUMMARY`, or `--summary-file PATH`):
- the scope and why;
- one row per rule: severity, files, findings, and whether it fails the run;
- the "not shown" line;
- **Start here:** the files with errors (up to 10) and a one-line fix hint per rule.

After a first import, this is the place to begin.

## Built-in rule severities

A deployment can set its own severity for built-in **warning** and **info** rules, to quiet a warning it never acts on or to make one fail the run:

```yaml
builtin:
  META001: info     # lastValidatedAt: report quietly
  META004: error    # references: required here
```

- The levels are `error`, `warning` and `info`. There is no "off": a finding stays visible.
- Built-in **error** rules (KQL001, ENVELOPE001, PAYLOAD001, …) cannot be changed, and an id that does not exist is rejected. Both are `CUSTOM000`.
- A finding emitted as an error is never lowered, for example META002–005 escalated by `policy.scaffoldStrict: true`.
- A changed finding says so: "[severity set in config/lint_custom.yml]".

`docs/reference/feature-catalog.md#lint-rules` lists every rule with its default severity.

## Typos: CUSTOM000

Problems with the file itself are reported as **`CUSTOM000`** (error), on every run and on every branch, so a broken file never switches checks off silently. That covers:

- invalid YAML (with the line), including a key given twice, such as a second `rules:` block (plain YAML would keep only the last one);
- an unknown key;
- an id without `CUSTOM-`, an id with other characters than letters, digits, `-`, `_` and `.`, or a duplicate id;
- an unknown kind;
- a bad `severity`, `scope` or `min_length`;
- a `builtin:` entry for an error rule, an unknown rule or an unknown level;
- **a path that is not a field of that kind**: neither in the kind's payload model nor used by any file of that kind under the lint path. The message suggests the closest field, e.g. `payload.descriptionText` → `payload.description`. Kinds without a payload model (everything except `defender_custom_detection` and `sentinel_analytic`) get no check on `payload.` paths.

Valid rules in the same file still run.

## How many existing detections would fail?

```bash
contentops lint --custom-report
```

This runs every custom rule on every file, ignoring `scope` and the branch (with `--changed` or `--changed-since` too: the report still lists every file), prints the findings and a count per rule, and leaves the custom findings out of the exit code. Use it before switching a rule to `scope: all`, before a bulk pull request, or to track the gap over time. A full lint shows the same gaps as `info`; the report keeps each rule's own severity and adds a count per rule.

## Findings on the pull request diff

Inside GitHub Actions, `contentops lint` also prints an annotation line
for selected findings, so they show on the file in the pull request's
*Files changed* view. This applies to every lint rule, not only custom ones:

- with `--changed-since` (as `validate.yml` runs it): every finding on
  a changed file, plus findings elsewhere that fail the run, plus
  `CUSTOM000`;
- without it: only findings that fail the run, plus `CUSTOM000`.

`--annotations auto|on|off` controls it (`auto`, the default, means on
when `GITHUB_ACTIONS=true`). Annotations never change the exit code.
Findings from `--custom-report` are not annotated.

Line numbers, in the annotation, the printed output and the run summary,
are lines of the YAML file. A KQL finding points at its line inside the
query: exactly for a `|` block (how ContentOps writes queries), and at
the first line of the query for folded, plain or quoted text. File paths
are repository paths, also when lint runs from a subfolder.

GitHub keeps the first 10 annotations of each level (error, warning,
notice) per step and drops the rest. Lint therefore prints errors first
and, within a level, `ENVELOPE`, `KQL`, `CUSTOM` and `PAYLOAD` findings
before the others (`META`), at most 10 per level, plus one notice that
counts what it left out. The job log and the run summary list every
finding. Other annotations in the same step, such as compiler warnings
in a composite action, share the same 10.

## Options

| Option | Default | Effect |
|---|---|---|
| `--custom-rules PATH` | `config/lint_custom.yml` | The rules file. Missing file: no custom rules. |
| `--changed-since REF` | none | Compare with `REF`: a detections-only change is linted on what it changes (see the scope table). |
| `--changed` | off | Shortcut: compare with the merge base of your branch and its base branch. |
| `--pr-branch BRANCH` | `$GITHUB_HEAD_REF` | Branch matched against `bot_branches`. |
| `--summary-file PATH` | `$GITHUB_STEP_SUMMARY` | Where to append the run summary. |
| `--custom-report` | off | Report mode, described above. |
| `--annotations auto\|on\|off` | `auto` | GitHub annotations, described above. |

`contentops new` does not apply custom rules: a freshly scaffolded rule still carries `TODO` text.
