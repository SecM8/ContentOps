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
    ANNOTATION_MODES,
    annotations_enabled,
    format_annotation,
)
from contentops.lint.custom_rules import (
    CONFIG_RULE_ID,
    DEFAULT_CUSTOM_RULES_PATH,
    RULE_ID_PREFIX,
    CustomLintRun,
    branch_is_skipped,
    load_custom_rules,
)
from contentops.lint.kql import at_or_above
from contentops.lint.runner import lint_assets


def _annotation_changed_files(
    custom: CustomLintRun, changed_since: str | None,
) -> frozenset[Path] | None:
    """Files changed since ``changed_since``, for choosing annotations.

    Reuses the diff the custom rules already resolved. Otherwise best
    effort: annotations must never fail lint, so a ref git cannot
    resolve just means "annotate gating findings only"."""
    if not changed_since:
        return None
    if custom.changed is not None:
        return custom.changed
    from contentops.utils.git_diff import GitDiffError, changed_paths
    try:
        return frozenset(changed_paths(changed_since))
    except GitDiffError:
        return None


def _custom_run(
    custom_rules_path: Path | None,
    changed_since: str | None,
    pr_branch: str | None,
    custom_report: bool,
) -> CustomLintRun:
    """Load ``config/lint_custom.yml`` and resolve what this run applies."""
    path = custom_rules_path or DEFAULT_CUSTOM_RULES_PATH
    config, findings = load_custom_rules(path)
    skipped = branch_is_skipped(pr_branch, config.skip_branches)
    changed = None
    # Only ask git when a rule needs it, so a deployment without a rules
    # file (or with scope: all rules only) never depends on the ref.
    needs_diff = (
        changed_since
        and not custom_report
        and not skipped
        and any(rule.scope == "changed" for rule in config.rules)
    )
    if needs_diff:
        from contentops.utils.git_diff import GitDiffError, changed_paths
        try:
            changed = frozenset(changed_paths(changed_since))
        except GitDiffError as exc:
            raise click.ClickException(f"--changed-since={changed_since}: {exc}") from exc
    return CustomLintRun(
        config=config, config_path=path, config_findings=tuple(findings),
        changed=changed, branch_skipped=skipped, report=custom_report,
    )


def _echo_custom_notes(run: CustomLintRun, pr_branch: str | None, linted) -> None:
    rules = run.config.rules
    if not rules:
        return
    if run.report:
        click.echo(
            f"\nCustom rules report ({run.config_path}; these findings do not "
            "affect the exit code):"
        )
        for rule in rules:
            files = sum(
                1 for lf in linted if any(f.rule_id == rule.id for f in lf.findings)
            )
            click.echo(f"  {rule.id}: {files} file(s)")
        return
    if run.branch_skipped:
        click.echo(
            f"Custom rules skipped: branch {pr_branch} matches skip_branches "
            f"in {run.config_path}."
        )
        return
    changed_only = sum(1 for rule in rules if rule.scope == "changed")
    if changed_only and run.changed is None:
        click.echo(
            f"{changed_only} custom rule(s) check changed files only; pass "
            "--changed-since <ref> to run them."
        )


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
        "Git ref. Custom rules with `scope: changed` check only the "
        "detections changed since REF; without this option they are "
        "skipped. Built-in rules always check every file."
    ),
)
@click.option(
    "--pr-branch", "pr_branch",
    envvar="GITHUB_HEAD_REF", default=None, metavar="BRANCH",
    help=(
        "Pull-request branch (default: $GITHUB_HEAD_REF). Custom rules "
        "are skipped when it starts with a `skip_branches` prefix from "
        "the rules file (by default the pipeline's own drift/, collect/, "
        "emergency-disable/ and lock/ PRs)."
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
        "GITHUB_ACTIONS=true. With --changed-since, every finding on a "
        "changed file is annotated; elsewhere only findings that fail the "
        "run (and CUSTOM000). Never changes the exit code."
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
    pr_branch: str | None,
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

    custom = _custom_run(custom_rules_path, changed_since, pr_branch, custom_report)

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
            lf.findings.extend(run_strict(lf.path, query))

    annotate = annotations_enabled(annotations_mode, os.environ)
    annotate_changed = (
        _annotation_changed_files(custom, changed_since) if annotate else None
    )
    repo_root = Path.cwd()
    effective_severity = "warning" if fail_on_warn else severity

    total_findings = 0
    gating_findings = 0
    for lf in linted:
        if not lf.findings:
            continue
        click.echo(str(lf.path))
        # In report mode the CUSTOM-* findings are information only;
        # CUSTOM000 (a broken rules file) still gates.
        gate_candidates = [
            f for f in lf.findings
            if not (custom.report and f.rule_id.startswith(RULE_ID_PREFIX))
        ]
        gating = at_or_above(gate_candidates, effective_severity)
        file_changed = (
            annotate_changed is not None and lf.path.resolve() in annotate_changed
        )
        for f in lf.findings:
            line_str = f"line {f.line}" if f.line is not None else "      "
            click.echo(
                f"  {f.rule_id} {f.severity:<7} {line_str:>8}: {f.message}"
            )
            if annotate and (
                (file_changed and f in gate_candidates)
                or f in gating
                or f.rule_id == CONFIG_RULE_ID
            ):
                click.echo(format_annotation(lf.path, f, repo_root=repo_root))
        total_findings += len(lf.findings)
        gating_findings += len(gating)

    files_with_findings = sum(1 for lf in linted if lf.findings)
    click.echo(
        f"\nLint summary: {len(linted)} files scanned, "
        f"{files_with_findings} with findings, {total_findings} finding(s) total."
    )
    _echo_custom_notes(custom, pr_branch, linted)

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
