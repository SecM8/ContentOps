# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0

"""Markdown run summary for ``contentops lint``.

Inside GitHub Actions the summary is appended to ``$GITHUB_STEP_SUMMARY``
and shows on the run page: what was linted and why, one row per rule,
and a short "start here" for the files with errors. It is written for
the moment a new deployment imports its tenant for the first time, but
every run gets it.

``FIX_HINTS`` is kept here, in code, because the docs are not part of
the installed package. ``tests/v2/test_lint_scope.py`` checks that every
built-in rule has one; ``docs/troubleshooting.md`` has the longer form.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from contentops.lint.kql import SEVERITY_RANK, LintFinding

FIX_HINTS: dict[str, str] = {
    "ENVELOPE001": "Fix what the message names: the YAML line, the field and its error, or the missing key.",
    "CUSTOM000": "Fix the line in config/lint_custom.yml the message names; for a path, use the suggested field.",
    "KQL000": "Read the appended detail; fix the allowlist entry or rebuild the strict-lint wrapper (scripts/build_kql_strict.*).",
    "KQL001": "Balance the brackets in the KQL.",
    "KQL002": "Close the open quote.",
    "KQL003": "Add a non-empty KQL body.",
    "KQL004": "Project explicit columns instead of `*`.",
    "KQL005": "Give `take` a numeric argument, or remove it.",
    "KQL006": "Project explicit columns rather than unpacking the bag.",
    "KQL007": "Enumerate the source tables explicitly instead of `union *`.",
    "KQL008": "Make sure the external data URL is approved and auditable.",
    "KQL009": "Shorten the query: move long static lists to a watchlist or a parser function.",
    "KQL010": "Confirm the cross-workspace read is intended; it is not portable across workspaces.",
    "KQL101": "Use `top N by <field>` for a bounded set, or remove `take` / `limit`.",
    "KQLOVERRIDE001": "Write an intended snippet as exactly `{{folder/file.yml}}`; other tokens are not substituted.",
    "KQLOVERRIDE002": "Use a relative path under overrides/.",
    "KQLOVERRIDE003": "Put `{{...}}` alone on its own line (a trailing `//` comment is allowed).",
    "KQLOVERRIDE004": "Make the snippet file valid YAML with a string `content:` key.",
    "META001": "Set lastValidatedAt to an ISO 8601 date after re-validating the rule.",
    "META002": "Add a one-paragraph summary of what the rule detects.",
    "META003": "Describe what the attacker actually does (threat context).",
    "META004": "Cite at least one source (CVE, ATT&CK page, advisory, blog).",
    "META005": "List at least one known false-positive scenario.",
    "META006": "Optionally document known evasion vectors or detection gaps.",
    "META007": "Optionally add 3-7 short triage steps (runbookUrl can carry the full playbook).",
    "META008": "Replace the scaffold TODO text, or move status back to experimental.",
    "META009": "Tune the query (preferred) or lower the severity to medium.",
    "PAYLOAD001": "Add the alertRuleTemplateName from the source template, or remove templateVersion.",
    "PAYLOAD002": "Shorten the displayName, or keep the explicit id in the envelope.",
    "PAYLOAD003": "Map the rule to at least one ATT&CK tactic and technique.",
    "PAYLOAD004": "Add a short SOC triage hint (or a string saying no action is needed).",
    "PAYLOAD005": "Redeclare FileProfile() output columns with column_ifexists() after the invoke.",
    "PAYLOAD006": "Re-project the entity-mapping columns after the FileProfile() invoke.",
    "PAYLOAD007": "Point the reference at an envelope id that exists, or restore the referenced envelope.",
    "PAYLOAD008": "Extend or remove expirationTimeUtc; an expired automation rule is skipped.",
    "PAYLOAD009": "Give automation rules on the same trigger different order values.",
    "PAYLOAD010": "Check whether the connector needs interactive consent after deploy.",
    "PAYLOAD012": "Declare roleAssignments for the playbook's managed identity.",
    "PAYLOAD014": "Add conditions to the close rule, or scope it to specific analytics.",
    "PAYLOAD015": "Move the value to the current Graph property and drop the deprecated key.",
    "PAYLOAD016": "Remove the entity-mapping entry that names no column, or point it at a query column.",
}

START_HERE_LIMIT = 10


@dataclass(frozen=True)
class ShownFinding:
    path: Path
    finding: LintFinding
    fails: bool


@dataclass(frozen=True)
class HiddenCounts:
    findings: int = 0
    errors: int = 0
    files: int = 0

    def line(self) -> str:
        return (
            f"Not shown: {self.findings} finding(s) ({self.errors} error(s)) in "
            f"{self.files} unchanged file(s). `contentops lint` shows everything."
        )


def _display(path: Path, repo_root: Path) -> str:
    try:
        return path.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _severities(values: Iterable[str]) -> str:
    return ", ".join(sorted(set(values), key=lambda s: -SEVERITY_RANK.get(s, -1)))


def safe_text(text: str) -> str:
    """``text`` with GitHub Actions workflow-command markers broken up
    (``::`` and the older ``##[``), so text from a detection or the
    rules file is never read as a command in the job log. The
    annotations lint prints on purpose are written separately."""
    # A Linux file name that is not UTF-8 carries surrogate escapes;
    # show those bytes as \udcXX instead of failing to print them.
    out = str(text).encode("utf-8", "backslashreplace").decode("utf-8")
    while "::" in out:
        out = out.replace("::", ": :")
    while "##[" in out:
        out = out.replace("##[", "## [")
    return out


def one_line(text: str) -> str:
    """``text`` on one line, made safe for the log (``safe_text``). A
    finding's message or a custom rule's id can hold line breaks
    (``message: |``), which would also break a list or table in the
    run summary."""
    return safe_text(" ".join(str(text).split()))


def _cell(text: str) -> str:
    """``text`` for a markdown table cell: one line, ``|`` escaped."""
    return one_line(text).replace("|", "\\|")


def render_summary(
    *,
    scope_line: str,
    shown: list[ShownFinding],
    hidden: HiddenCounts | None,
    custom_messages: Mapping[str, str],
    repo_root: Path,
) -> str:
    """The markdown block for one lint run."""
    lines = ["### contentops lint", "", f"**Scope:** {scope_line}", ""]

    by_rule: dict[str, list[ShownFinding]] = {}
    for item in shown:
        by_rule.setdefault(item.finding.rule_id, []).append(item)

    def sort_key(rule_id: str):
        items = by_rule[rule_id]
        top = max(SEVERITY_RANK.get(i.finding.severity, -1) for i in items)
        return (-top, -len({i.path for i in items}), rule_id)

    order = sorted(by_rule, key=sort_key)
    if order:
        lines += [
            "| Rule | Severity | Files | Findings | Fails the run |",
            "|---|---|---|---|---|",
        ]
        for rule_id in order:
            items = by_rule[rule_id]
            fails = "yes" if any(i.fails for i in items) else "no"
            lines.append(
                f"| {_cell(rule_id)} | {_severities(i.finding.severity for i in items)} | "
                f"{len({i.path for i in items})} | {len(items)} | {fails} |"
            )
    else:
        lines.append("No findings.")
    if hidden is not None and hidden.findings:
        lines += ["", hidden.line()]

    error_files: dict[str, list[str]] = {}
    for item in shown:
        if item.finding.severity == "error":
            ids = error_files.setdefault(_display(item.path, repo_root), [])
            if item.finding.rule_id not in ids:
                ids.append(item.finding.rule_id)

    hints = []
    for rule_id in order:
        hint = FIX_HINTS.get(rule_id) or custom_messages.get(rule_id)
        if not hint and rule_id.startswith("CUSTOM-"):
            hint = "See config/lint_custom.yml."
        if hint:
            hints.append(f"- **{one_line(rule_id)}**: {one_line(hint)}")

    if error_files or hints:
        lines += ["", "#### Start here", ""]
    if error_files:
        lines.append("Files with errors:")
        lines.append("")
        names = sorted(error_files)
        for name in names[:START_HERE_LIMIT]:
            lines.append(f"- `{name}`: {one_line(', '.join(error_files[name]))}")
        if len(names) > START_HERE_LIMIT:
            lines.append(f"- … and {len(names) - START_HERE_LIMIT} more file(s)")
        lines.append("")
    if hints:
        lines.append("How to fix:")
        lines.append("")
        lines += hints
        lines.append("")
    lines += [
        "Rule reference: docs/reference/feature-catalog.md#lint-rules. "
        "Your own rules: docs/reference/custom-lint-rules.md.",
        "",
    ]
    return "\n".join(lines) + "\n"


__all__ = [
    "FIX_HINTS",
    "HiddenCounts",
    "START_HERE_LIMIT",
    "ShownFinding",
    "render_summary",
]
