# Custom lint rules

`contentops lint` runs the built-in rules (`ENVELOPE001`, `KQL*`,
`META*`, `PAYLOAD*`; see [feature-catalog.md](feature-catalog.md#lint-rules)).
A deployment can add its own checks in **`config/lint_custom.yml`**,
without writing code. The typical case is "every detection of this
kind needs a description in one of these fields".

Start from [`config/lint_custom.yml.example`](../../config/lint_custom.yml.example).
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
    severity: error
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

## Only the detections a pull request changes

- **`scope: changed`** (the default) checks only detections whose file changed since a git ref. `validate.yml` passes `--changed-since origin/<base branch>`, so a pull request is checked on the detections it adds, modifies or renames. Existing detections nobody touches are not checked.
  - A bulk change, such as a rename of many rules, checks every file it touches.
  - Without `--changed-since` (the nightly `lint-regression` job, a plain local `contentops lint`), these rules are skipped and lint prints a one-line note.
- **`scope: all`** checks every detection on every run, including `lint-regression` on main.

Run it locally like the pull request does:

```bash
git fetch origin
contentops lint --changed-since origin/main
```

`--changed-since` compares with that ref's tip. On a branch that is behind main, files changed on main since you branched also count, so rebase first or pass the merge base (`$(git merge-base origin/main HEAD)`).

## Pull requests the pipeline opens

The pipeline opens its own pull requests:
- **`drift/auto-*`** and **`collect/*`** import from the tenant;
- **`emergency-disable/*`** and **`lock/*`** flip a rule's status in a hurry.

A content rule must not turn these red, so by default no custom rule runs when the pull request branch starts with one of these prefixes. Lint reads the branch from `GITHUB_HEAD_REF`, which Actions sets on pull request jobs, or from `--pr-branch`. Change the list with `skip_branches` (`[]` checks every branch):

```yaml
skip_branches: [drift/, collect/, emergency-disable/, lock/]
```

Rules that arrive through drift or collect are therefore checked the first time a person changes them in a pull request.

## Typos: CUSTOM000

Problems with the file itself are reported as **`CUSTOM000`** (error), on every run and on every branch, so a broken file never switches checks off silently. That covers:

- invalid YAML (with the line);
- an unknown key;
- an id without `CUSTOM-`, or a duplicate id;
- an unknown kind;
- a bad `severity`, `scope` or `min_length`;
- **a path that is not a field of that kind**: neither in the kind's payload model nor used by any file of that kind under the lint path. The message suggests the closest field, e.g. `payload.descriptionText` → `payload.description`. Kinds without a payload model (everything except `defender_custom_detection` and `sentinel_analytic`) get no check on `payload.` paths.

Valid rules in the same file still run.

## How many existing detections would fail?

```bash
contentops lint --custom-report
```

This runs every custom rule on every file, ignoring `scope` and the branch, prints the findings and a count per rule, and leaves the custom findings out of the exit code. Use it before switching a rule to `scope: all`, before a bulk pull request, or to track the gap over time.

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

## Options

| Option | Default | Effect |
|---|---|---|
| `--custom-rules PATH` | `config/lint_custom.yml` | The rules file. Missing file: no custom rules. |
| `--changed-since REF` | none | Enables `scope: changed` rules for files changed since `REF`. |
| `--pr-branch BRANCH` | `$GITHUB_HEAD_REF` | Branch matched against `skip_branches`. |
| `--custom-report` | off | Report mode, described above. |
| `--annotations auto\|on\|off` | `auto` | GitHub annotations, described above. |

`contentops new` does not apply custom rules: a freshly scaffolded rule still carries `TODO` text.
