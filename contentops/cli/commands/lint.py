# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0

"""``contentops lint`` command."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import click

from contentops.core.asset import Asset
from contentops.lint.annotations import (
    omitted_notice,
    select_annotations,
    ANNOTATION_MODES,
    annotations_enabled,
    format_annotation,
)
from contentops.lint.custom_rules import (
    CONFIG_RULE_ID,
    DEFAULT_CUSTOM_RULES_PATH,
    RULE_ID_PREFIX,
    CustomLintRun,
    CustomRulesConfig,
    apply_builtin_overrides,
    is_not_enforced,
    load_custom_rules,
)
from contentops.lint.kql import SEVERITY_RANK
from contentops.lint.runner import lint_assets
from contentops.lint.scope import CHANGED, CROSS_FILE_RULES, branch_matches, decide_scope
from contentops.lint.summary import HiddenCounts, ShownFinding, one_line, render_summary, safe_text

# A first import reports everything; only these still fail the run.
_FIRST_IMPORT_GATING = frozenset({"ENVELOPE001", CONFIG_RULE_ID})


def _resolve_ref(changed: bool, changed_since: str | None) -> str | None:
    """The base ref to compare with: ``--changed-since``, or for
    ``--changed`` the merge base with the branch's base branch."""
    if changed and changed_since:
        raise click.UsageError("--changed and --changed-since cannot be combined.")
    if not changed:
        return changed_since
    from contentops.utils.git_diff import GitDiffError, default_base_ref, merge_base
    base = default_base_ref()
    try:
        sha = merge_base(base)
    except GitDiffError as exc:
        raise click.ClickException(
            f"--changed: cannot find where this branch left {base} ({exc}). "
            "Run `git fetch origin` first, or pass --changed-since <ref>."
        ) from exc
    click.echo(f"Comparing with {base} (merge base {sha[:12]}).")
    return sha


def _changed_files(
    ref: str | None, config: CustomRulesConfig, *, custom_report: bool, bot: bool,
) -> frozenset[Path] | None:
    """Files changed since ``ref``; ``None`` without a ref.

    If git cannot compare, lint falls back to a full lint (how it always
    worked), unless a custom ``scope: changed`` rule depends on the diff:
    then it stops with an error rather than silently not enforcing."""
    if not ref:
        return None
    from contentops.utils.git_diff import GitDiffError, changed_paths
    try:
        return frozenset(changed_paths(ref))
    except GitDiffError as exc:
        needs_diff = (
            not custom_report and not bot
            and any(rule.scope == "changed" for rule in config.rules)
        )
        if needs_diff:
            raise click.ClickException(f"--changed-since={ref}: {exc}") from exc
        click.echo(f"Note: could not compare with {ref} ({exc}); linting every detection.")
        return None


def _first_import(ref: str | None, changed: frozenset[Path] | None, detections_path: Path) -> bool:
    """True when the base ref holds no detection files yet, of any kind:
    ``--path detections/<kind>`` (or a folder inside a kind) asks about
    the whole detections folder, so a new kind or team folder in an
    existing library is not a first import."""
    if not ref or changed is None:
        return False
    from contentops.utils.git_diff import GitDiffError, base_has_detections, repo_root
    kinds = [a.value for a in Asset]
    try:
        # git names files from the repository root, whatever the cwd.
        top = repo_root()
        parts = detections_path.resolve().relative_to(top).parts
        # The library is the folder above the outermost kind folder.
        cut = next((i for i, part in enumerate(parts) if part in kinds), len(parts))
        rel = "/".join(parts[:cut])
        return not base_has_detections(ref, rel, kinds, repo=top)
    except (GitDiffError, ValueError):
        return False


def _untracked(changed: frozenset[Path] | None) -> frozenset[Path]:
    if changed is None:
        return frozenset()
    from contentops.utils.git_diff import GitDiffError, untracked_paths
    try:
        return untracked_paths()
    except GitDiffError:
        return frozenset()


def _echo_custom_report(run: CustomLintRun, linted) -> None:
    rules = run.config.rules
    if not (run.report and rules):
        return
    click.echo(
        f"\nCustom rules report ({run.config_path}; these findings do not "
        "affect the exit code):"
    )
    for rule in rules:
        files = sum(
            1 for lf in linted if any(f.rule_id == rule.id for f in lf.findings)
        )
        click.echo(f"  {one_line(rule.id)}: {files} file(s)")


@click.command("lint")
@click.option(
    "--path", "detections_path",
    type=click.Path(exists=True, path_type=Path),
    default=Path("detections"),
    help="Root detections directory.",
)
@click.option(
    "--asset",
    type=click.Choice([a.value for a in Asset]),
    default=None,
    help="Restrict to one asset kind.",
)
@click.option(
    "--severity",
    type=click.Choice(["error", "warning", "info"]),
    default="error",
    help="Exit non-zero if any finding is at-or-above this severity.",
)
@click.option(
    "--fail-on-warn",
    is_flag=True,
    default=False,
    help="Treat warnings as gating (exit 1 if any warning is reported).",
)
@click.option(
    "--strict", "strict_mode", is_flag=True, default=False,
    help=(
        "Augment regex lint with strict policy rules (F1). Ships "
        "with KQL101 (`| take` / `| limit` in production rules, warning). "
        "If the optional Kusto.Language wrapper is installed at "
        "tools/kql_strict.dll, its semantic diagnostics are layered "
        "on top; otherwise an advisory is printed once and Python "
        "rules continue. See contentops/lint/strict_rules.py for the "
        "rule registry."
    ),
)
@click.option(
    "--custom-rules", "custom_rules_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help=(
        "User-defined rules file (default: config/lint_custom.yml; when "
        "that default is missing there are no custom rules). See "
        "docs/reference/custom-lint-rules.md."
    ),
)
@click.option(
    "--changed-since", "changed_since",
    default=None, metavar="REF",
    help=(
        "Git ref the pull request is compared with (validate.yml passes "
        "origin/<base>). When every changed file is a detection, lint "
        "shows and enforces findings for the changed detections only; "
        "otherwise (tool or config changes, pipeline PRs) it lints "
        "everything. Without this option lint checks everything."
    ),
)
@click.option(
    "--changed", "changed_shortcut", is_flag=True, default=False,
    help=(
        "Run the pull request's check locally: --changed-since the point "
        "where this branch left origin/$GITHUB_BASE_REF, origin/HEAD or "
        "origin/main. Run `git fetch origin` first."
    ),
)
@click.option(
    "--pr-branch", "pr_branch",
    envvar="GITHUB_HEAD_REF", default=None, metavar="BRANCH",
    help=(
        "Pull-request branch (default: $GITHUB_HEAD_REF). A branch that "
        "starts with a `bot_branches` prefix from the rules file (by "
        "default the pipeline's own drift/, collect/, emergency-disable/ "
        "and lock/ PRs) gets the full lint, and custom rules only "
        "inform there."
    ),
)
@click.option(
    "--summary-file", "summary_file",
    envvar="GITHUB_STEP_SUMMARY", default=None, metavar="PATH",
    type=click.Path(dir_okay=False, path_type=Path),
    help=(
        "Append a markdown summary (scope, one row per rule, where to "
        "start). Defaults to $GITHUB_STEP_SUMMARY, so it shows on the "
        "Actions run page."
    ),
)
@click.option(
    "--custom-report", is_flag=True, default=False,
    help=(
        "Run every custom rule on every file, ignoring scope and branch, "
        "print a count per rule, and keep custom findings out of the "
        "exit code. Shows the existing gaps without failing."
    ),
)
@click.option(
    "--annotations", "annotations_mode",
    type=click.Choice(ANNOTATION_MODES), default="auto", show_default=True,
    help=(
        "Print GitHub Actions annotations (`::error file=...`) so findings "
        "show on the file in the pull request diff. `auto` = on when "
        "GITHUB_ACTIONS=true. Every shown finding on a changed file is "
        "annotated; elsewhere only findings that fail the run (and "
        "CUSTOM000). Never changes the exit code."
    ),
)
def lint_cmd(
    detections_path: Path,
    asset: str | None,
    severity: str,
    fail_on_warn: bool,
    strict_mode: bool,
    custom_rules_path: Path | None,
    changed_since: str | None,
    changed_shortcut: bool,
    pr_branch: str | None,
    summary_file: Path | None,
    custom_report: bool,
    annotations_mode: str,
) -> None:
    """Run pure-Python KQL lint checks across all detections.

    The full set of rules (ENVELOPE001, KQL00x, META00x, PAYLOAD00x,
    CUSTOM000) is documented in docs/reference/generated-catalog.md,
    which is auto-regenerated from the live rule registry. Use that as
    the canonical source of truth -- this command's help shows option
    flags, not rule details. A deployment's own rules (CUSTOM-*) come
    from config/lint_custom.yml.
    """
    asset_filter = Asset(asset) if asset else None

    # Resolve the META002-005 strict-vs-lenient policy from tenant.yml.
    # Lenient-by-default everywhere:
    #   1. tenant.yml absent (fresh clone, CI without tenant secret,
    #      unit tests) -> LENIENT.
    #   2. tenant.yml present but policy block / scaffoldStrict unset
    #      -> LENIENT. Matches the operational reality that the G24
    #      authoring backlog still exists on collected envelopes; a
    #      fresh tenant.yml should not fail CI on metadata gaps the
    #      operator hasn't authored yet.
    # The only path to strict mode is explicit
    # ``policy.scaffoldStrict: true``.
    try:
        from contentops.config import load_tenant_config
        cfg = load_tenant_config()
        strict_policy = cfg.is_scaffold_strict()
    except Exception:
        strict_policy = False

    rules_path = custom_rules_path or DEFAULT_CUSTOM_RULES_PATH
    config, config_findings = load_custom_rules(rules_path)
    bot = branch_matches(pr_branch, config.bot_branches)
    ref = _resolve_ref(changed_shortcut, changed_since)
    changed = _changed_files(ref, config, custom_report=custom_report, bot=bot)
    scope = decide_scope(
        changed, detections_path, pr_branch, config.bot_branches,
        first_import=_first_import(ref, changed, detections_path),
        untracked=_untracked(changed),
        no_diff_reason=(
            f"could not compare with {ref}" if ref else "no --changed-since or --changed given"
        ),
    )
    custom = CustomLintRun(
        config=config, config_path=rules_path,
        config_findings=tuple(config_findings), scope=scope, report=custom_report,
    )

    linted = lint_assets(
        detections_path,
        asset_filter=asset_filter,
        strict_policy=strict_policy,
        custom=custom,
    )

    # F1 strict mode — augment each LintedFile's findings with the
    # Kusto.Language parser output (or the advisory if not installed).
    if strict_mode:
        from contentops.lint.strict import (
            ADVISORY_MESSAGE, is_available, run_strict,
        )
        from contentops.lint.runner import _query_for as _strict_query_for  # type: ignore
        from contentops.lint.runner import query_lines_to_file_lines
        if not is_available():
            click.echo(f"[strict] {ADVISORY_MESSAGE}")
        for lf in linted:
            try:
                from contentops.core.discovery import load_asset
                la = load_asset(lf.path)
                query = _strict_query_for(la)
            except Exception:
                query = None
            if not query:
                continue
            # run_strict repeats the Python policy rules lint_assets
            # already ran (KQL101): keep one of each.
            seen = set(lf.findings)
            lf.findings.extend(
                f for f in query_lines_to_file_lines(run_strict(lf.path, query), la)
                if f not in seen
            )

    # This deployment's severity for built-in warning / info rules
    # (`builtin:` in config/lint_custom.yml), before display and gating.
    if config.builtin:
        for lf in linted:
            lf.findings = apply_builtin_overrides(
                lf.findings, config.builtin, rules_path.as_posix(),
            )

    annotate = annotations_enabled(annotations_mode, os.environ)
    # Paths in annotations and the summary are repository paths (what
    # GitHub matches), also when lint runs from a subfolder.
    from contentops.utils.git_diff import GitDiffError
    from contentops.utils.git_diff import repo_root as git_repo_root
    try:
        repo_root = git_repo_root()
    except GitDiffError:
        repo_root = Path.cwd()
    gate_rank = SEVERITY_RANK["warning" if fail_on_warn else severity]
    enforced_everywhere = {r.id for r in config.rules if r.scope == "all"}

    def in_view(file_changed: bool, finding) -> bool:
        if scope.kind != CHANGED or file_changed:
            return True
        if custom.report and finding.rule_id.startswith(RULE_ID_PREFIX):
            return True  # the report shows every file's gaps
        return (
            finding.rule_id in CROSS_FILE_RULES
            or finding.rule_id == CONFIG_RULE_ID
            or finding.rule_id in enforced_everywhere
        )

    def gates(finding) -> bool:
        if custom.report and finding.rule_id.startswith(RULE_ID_PREFIX):
            return False  # report mode: information only
        if is_not_enforced(finding):
            return False  # "(not enforced here)": informs, never fails
        if scope.first_import and finding.rule_id not in _FIRST_IMPORT_GATING:
            return False
        return SEVERITY_RANK.get(finding.severity, -1) >= gate_rank

    shown: list[ShownFinding] = []
    to_annotate: list = []
    hidden_findings = hidden_errors = hidden_files = 0
    changed_linted = 0
    for lf in linted:
        file_changed = scope.file_changed(lf.path, lf.sidecars)
        if file_changed:
            changed_linted += 1
        view = [f for f in lf.findings if in_view(file_changed, f)]
        not_shown = [f for f in lf.findings if not in_view(file_changed, f)]
        if not_shown:
            hidden_findings += len(not_shown)
            hidden_errors += sum(1 for f in not_shown if f.severity == "error")
            hidden_files += 1
        if not view:
            continue
        click.echo(safe_text(str(lf.path)))
        for f in view:
            line_str = f"line {f.line}" if f.line is not None else "      "
            click.echo(
                f"  {one_line(f.rule_id)} {f.severity:<7} {line_str:>8}: {one_line(f.message)}"
            )
            fails = gates(f)
            shown.append(ShownFinding(lf.path, f, fails))
            report_only = custom.report and f.rule_id.startswith(RULE_ID_PREFIX)
            if annotate and (
                (file_changed and not report_only) or fails or f.rule_id == CONFIG_RULE_ID
            ):
                to_annotate.append((lf.path, f))

    if to_annotate:
        kept, omitted = select_annotations(to_annotate)
        if omitted:
            click.echo(omitted_notice(omitted))
        for path, finding in kept:
            click.echo(format_annotation(path, finding, repo_root=repo_root))

    total_findings = len(shown)
    gating_findings = sum(1 for item in shown if item.fails)
    files_with_findings = len({item.path for item in shown})
    click.echo(
        f"\nLint summary: {len(linted)} files scanned, "
        f"{files_with_findings} with findings, {total_findings} finding(s) total."
    )
    hidden_counts = HiddenCounts(hidden_findings, hidden_errors, hidden_files)
    if hidden_findings:
        click.echo(hidden_counts.line())
    scope_line = scope.describe(len(linted), changed_linted)
    click.echo(safe_text(f"Scope: {scope_line}."))
    _echo_custom_report(custom, linted)

    if summary_file is not None:
        text = render_summary(
            scope_line=scope_line, shown=shown,
            hidden=hidden_counts if scope.kind == CHANGED else None,
            custom_messages={r.id: r.message for r in config.rules if r.message},
            repo_root=repo_root,
        )
        try:
            # backslashreplace: a file name that is not UTF-8 stays visible
            # (as \udcXX) instead of stopping the run.
            with summary_file.open("a", encoding="utf-8", errors="backslashreplace") as fh:
                fh.write(text)
        except OSError as exc:
            click.echo(f"Note: could not write the run summary to {summary_file} ({exc}).")

    # Surface the META strict-mode state so operators can connect
    # "my build went red after I filled out the policy block" to the
    # right knob. Only print when there are META002-005 findings —
    # the message is irrelevant noise otherwise.
    has_meta_strict_findings = any(
        f.rule_id in ("META002", "META003", "META004", "META005")
        for lf in linted for f in lf.findings
    )
    if has_meta_strict_findings:
        if strict_policy:
            click.echo(
                "META rules in strict mode "
                "(tenant.policy.scaffoldStrict=true). META002-005 "
                "errors are CI-blocking. Remove the flag or set it "
                "false to downgrade these to warnings while the "
                "authoring backlog drains."
            )
        else:
            click.echo(
                "META rules in lenient mode "
                "(tenant.policy.scaffoldStrict=false, the default). "
                "META002-005 are warnings; set "
                "`policy.scaffoldStrict: true` in config/tenant.yml "
                "once the authoring backlog is drained to gate CI on "
                "metadata gaps."
            )

    if gating_findings:
        gate_label = "warning" if fail_on_warn else severity
        click.echo(
            f"{gating_findings} finding(s) at-or-above severity '{gate_label}'."
        )
        sys.exit(1)
