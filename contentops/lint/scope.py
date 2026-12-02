# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0

"""What a lint run checks: the changed detections, or everything.

One rule, decided from the changed files and the pull request branch:

* **changed** -- lint runs with a base ref (``--changed-since`` or
  ``--changed``), the branch is not one the pipeline opens itself, and
  every changed file is under the detections path. Findings are shown
  and enforced for the changed detections only (plus the cross-file
  rules, which a change can trigger on a file it does not touch).
* **full** -- everything else, which is how lint always worked: the
  pipeline's own PRs (imports such as ``collect/`` and ``drift/``),
  PRs that change anything outside the detections path (tool code,
  ``config/``, ``overrides/``, schemas), and runs without a base ref
  (the nightly ``lint-regression`` job, a plain ``contentops lint``).

``first_import`` marks a base that holds no detection files yet: a new
deployment's first import. Lint then reports instead of failing, except
for files that do not load.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

# Built-in rules a change can trigger on a file it does not touch
# (contentops.lint.support_assets.lint_support_assets_repo): a deleted
# playbook leaves an unchanged automation rule with a dangling
# reference; a new rule can collide with an unchanged rule's order.
CROSS_FILE_RULES: frozenset[str] = frozenset({"PAYLOAD007", "PAYLOAD009"})

CHANGED = "changed"
FULL = "full"


def branch_matches(branch: str | None, prefixes: Iterable[str]) -> bool:
    """True when ``branch`` starts with one of ``prefixes``."""
    if not branch:
        return False
    return any(branch.startswith(prefix) for prefix in prefixes)


@dataclass(frozen=True)
class LintScope:
    kind: str
    reason: str
    changed: frozenset[Path] | None = None
    bot_branch: bool = False
    first_import: bool = False

    def file_changed(self, path: Path, sidecars: Iterable[Path] | None = None) -> bool:
        """True when ``path`` (or a file it is loaded with) changed.

        A sidecar such as a playbook's ``<id>.workflow.json`` counts.
        ``sidecars`` lists them when they are known (an empty list: none);
        only when they are unknown (``None``) does a changed file next to
        ``path`` whose name starts with its stem count instead."""
        if self.changed is None:
            return False
        resolved = path.resolve()
        if resolved in self.changed:
            return True
        if sidecars is not None:
            return any(p.resolve() in self.changed for p in sidecars)
        stem_prefix = resolved.stem + "."
        return any(
            p.parent == resolved.parent and p.name.startswith(stem_prefix)
            for p in self.changed
        )

    def describe(self, total_files: int, changed_files: int) -> str:
        if self.kind == CHANGED:
            text = (
                f"changed detections ({changed_files} of {total_files} file(s)); "
                f"{self.reason}"
            )
        else:
            text = f"all detections ({total_files} file(s)); {self.reason}"
        if self.first_import:
            text += (
                ". First import: the base has no detections yet, so findings "
                "are reported and only files that do not load fail the run"
            )
        return text


def _is_under(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _display(path: Path) -> str:
    try:
        return path.relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def decide_scope(
    changed: frozenset[Path] | None,
    detections_path: Path,
    branch: str | None,
    bot_branches: Iterable[str],
    *,
    first_import: bool = False,
    untracked: frozenset[Path] = frozenset(),
    no_diff_reason: str = "no --changed-since or --changed given",
) -> LintScope:
    """Apply the scope rule (see the module docstring).

    ``untracked`` files outside the detections path (local scratch
    files) are never part of a pull request, so they do not widen the
    scope; an untracked file inside it is a new detection and counts.

    A pipeline branch stays one without a diff (no base ref, or git
    could not compare): its custom rules only inform either way.
    ``no_diff_reason`` says why there is no diff."""
    if branch_matches(branch, bot_branches):
        return LintScope(
            FULL, f"pipeline pull request (branch {branch})",
            changed, True, first_import,
        )
    if changed is None:
        return LintScope(FULL, no_diff_reason, None, False, first_import)
    root = detections_path.resolve()
    outside = sorted(p for p in changed if not _is_under(p, root) and p not in untracked)
    if outside:
        more = f" and {len(outside) - 1} more" if len(outside) > 1 else ""
        return LintScope(
            FULL,
            f"the pull request also changes {_display(outside[0])}{more}, "
            f"outside {detections_path.as_posix()}/",
            changed, False, first_import,
        )
    return LintScope(
        CHANGED, "the pull request changes only detections",
        changed, False, first_import,
    )


__all__ = [
    "CHANGED",
    "CROSS_FILE_RULES",
    "FULL",
    "LintScope",
    "branch_matches",
    "decide_scope",
]
