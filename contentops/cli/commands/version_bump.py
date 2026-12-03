# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0

"""``contentops version-bump``: give the changed detections their new version.

Every change to a detection needs a new ``version`` (the version check in
``validate``). This command does the bump with the same rules
(:mod:`contentops.version_bump`): each detection the branch changed since it
left its base branch, whose version is still the base version, gets the next
patch version. Already bumped, cosmetic-only, new and deleted files are left
alone, so running it twice changes nothing.

The pull-request bot (``.github/workflows/version-bump.yml``) runs it for
authors who do not run ``contentops`` themselves; ``--json`` gives the bot
what it reports on the pull request.
"""

from __future__ import annotations

import json
import sys

import click


@click.command("version-bump")
@click.option(
    "--since", "since", default=None, metavar="REF",
    help=(
        "Base branch to compare with: the bump counts changes since this "
        "branch left REF. Default: origin/$GITHUB_BASE_REF, origin/HEAD or "
        "origin/main. Run `git fetch origin` first."
    ),
)
@click.option(
    "--check", is_flag=True, default=False,
    help="Only report; exit 1 when a detection needs a new version. Writes nothing.",
)
@click.option(
    "--json", "as_json", is_flag=True, default=False,
    help="Print the result as JSON (the pull-request bot reads it).",
)
def version_bump_cmd(since: str | None, check: bool, as_json: bool) -> None:
    """Give every detection this branch changed the next patch version.

    Same rules as the version check in CI: a detection whose content changed
    (not only its formatting) and whose version did not, gets X.Y.Z+1. A
    version that is not a plain X.Y.Z is reported, to be set by hand. A
    detection the base branch also gave a new version since this branch
    started is reported too: bring the base branch in first (exit 1). So
    is a detection that is, or loads, a symbolic link: links are never
    followed, so put the file itself there (exit 1).
    """
    from contentops.utils.git_diff import GitDiffError, default_base_ref
    from contentops.version_bump import run_bump

    ref = since or default_base_ref()
    try:
        report = run_bump(ref, check=check)
    except GitDiffError as exc:
        raise click.ClickException(
            f"cannot compare this branch with {ref} ({exc}). "
            "Run `git fetch origin` first, or pass --since <ref>."
        ) from exc

    if as_json:
        # File names and ids come from the branch. The runner reads a legacy
        # "##[warning]" anywhere in a line, inside a JSON string too: write
        # the markers as JSON unicode escapes (they only occur in strings),
        # so the decoded report stays the same.
        text = json.dumps(report.to_json(), indent=1)
        click.echo(text.replace("##[", "\\u0023#[").replace("::", ":\\u003a"))
    else:
        from contentops.lint.summary import one_line

        def say(text: str) -> None:
            # File names and versions come from the branch: one line each,
            # never read as a workflow command when this runs in CI.
            click.echo(one_line(text))

        for r in report.bumped:
            if r.new is None:
                say(f"{r.path}: needs a new version (now {r.old})")
            else:
                say(f"{r.path}: {r.old} -> {r.new}")
        for r in report.by_hand:
            say(f"{r.path}: version {r.old!r} is not a plain X.Y.Z; set the new version by hand.")
        for b in report.update_branch:
            say(
                f"{b.path}: {ref} changed this detection since this branch started "
                f"(it is at {b.target_version} there). Bring the latest {ref} into this "
                "branch first, then run this again."
            )
        for n in report.linked:
            say(f"{n.path}: {n.reason}")
        if not (report.bumped or report.by_hand or report.update_branch or report.linked):
            say("Every changed detection already has a new version.")
    left_over = (
        report.by_hand or report.update_branch or report.linked or (check and report.bumped)
    )
    sys.exit(1 if left_over else 0)


__all__ = ["version_bump_cmd"]
