# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0
"""Fail CI when a detection envelope changed but its ``version`` field did not.

DESIGN §4 requires a new ``version`` on every meaningful change. For every
YAML file under ``detections/`` that the pull request changed (``base...HEAD``),
the envelope is compared with the base; the check refuses it when the
content changed and the version did not. The rules live in
``contentops.version_bump``, shared with ``contentops version-bump`` (which
the pull-request bot runs), so the check and the bump never disagree:

  * Cosmetic-only diffs (whitespace, key order, comments, CRLF) are exempt:
    the envelope is YAML-parsed on both sides and compared without its
    ``version``.
  * New and deleted files are exempt; a renamed file is compared with its
    old path; a changed playbook sidecar (``.workflow.json``) needs a bump of
    the envelope that loads it.
  * Pure "must differ" check, no ordering.

``CONTENTOPS_VERSION_BUMP_BOT=true`` (set by validate.yml when the bot runs
on this pull request) tells the author that the bot adds the bump.

Exit codes:
  0 — every changed file has a new version (or is new / deleted).
  1 — at least one file changed without a new version.
  2 — git plumbing failed (unexpected; surfaces as CI red).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# Local runs without an installed package: find contentops in the repo.
_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.append(_REPO_ROOT)

from contentops.lint.summary import one_line  # noqa: E402
from contentops.utils.git_diff import GitDiffError  # noqa: E402
from contentops.version_bump import (  # noqa: E402
    DETECTIONS_ROOT,
    SIDECAR_SUFFIX,
    find_needed_bumps,
)
from contentops.version_bump import parse_doc as _parse_doc  # noqa: E402
from contentops.version_bump import requires_bump as _requires_bump  # noqa: E402

BOT_ENV = "CONTENTOPS_VERSION_BUMP_BOT"


def _how_to_fix(needed: list | None = None) -> str:
    """What the author does next. ``needed`` holds the failures; a
    symbolic link cannot be bumped, by the bot or by anyone: the file
    itself has to be put in its place."""
    needed = needed or []
    lines: list[str] = []
    if any(item.linked for item in needed):
        lines.append(
            "contentops does not follow symbolic links under detections/: put "
            "the file itself in place of each link."
        )
    if not needed or not all(item.linked for item in needed):
        if os.environ.get(BOT_ENV, "").strip().lower() == "true":
            lines.append(
                "The version-bump bot adds this to your pull request within a minute. "
                "You don't need to change the version yourself.\n"
                "No commit or comment from the bot after a few minutes? Its run "
                "(Actions -> Version bump) says why. Raise the last number of "
                "`version` by hand (1.0.3 -> 1.0.4), or ask the reviewer."
            )
        else:
            lines.append(
                "Bump the `version` field in each changed envelope before merge: run "
                "`contentops version-bump` (or `python -m contentops version-bump`), or "
                "raise the last number of `version` by hand."
            )
    return "\n" + "\n".join(lines)


def main(base_ref: str) -> int:
    try:
        needed = find_needed_bumps(base_ref, committed=True)
    except GitDiffError as exc:
        print(f"git diff failed: {one_line(str(exc))}", file=sys.stderr)
        return 2
    if needed:
        print("Version-bump check failed:", file=sys.stderr)
        for item in needed:
            # File names and reasons come from the pull request: one line,
            # never read as a workflow command.
            print(f"  - {one_line(item.path)}: {one_line(item.reason)}", file=sys.stderr)
        print(_how_to_fix(needed), file=sys.stderr)
        return 1
    return 0


__all__ = ["DETECTIONS_ROOT", "SIDECAR_SUFFIX", "_parse_doc", "_requires_bump", "main"]


if __name__ == "__main__":
    base = sys.argv[1] if len(sys.argv) > 1 else "origin/main"
    sys.exit(main(base))
