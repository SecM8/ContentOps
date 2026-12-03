# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0
"""Entry point of the version-bump bot (``.github/workflows/version-bump.yml``).

It runs the bump engine (:func:`contentops.version_bump.run_bump`) directly,
never the ``contentops`` CLI: the CLI loads a ``.env`` from the working
folder, and the bot works inside the pull request's checkout, whose files
must only ever be read as data. The workflow installs contentops from the
base branch and starts this script with ``python -I`` (no environment
variables, no working folder on ``sys.path``).

Writes the JSON report and the step outputs ``bumped``, ``by_hand`` and
``update_branch`` (counts) for the commit and comment steps.

Exit codes: 0 done (whatever was found); 2 git could not compare.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Without an installed package: find contentops next to this script.
_TOOL_ROOT = str(Path(__file__).resolve().parents[1])
if _TOOL_ROOT not in sys.path:
    sys.path.append(_TOOL_ROOT)

from contentops.lint.summary import one_line  # noqa: E402
from contentops.utils.git_diff import GitDiffError  # noqa: E402
from contentops.version_bump import run_bump  # noqa: E402


def _say(text: str, *, err: bool = False) -> None:
    """Print one log line. File names, rule ids and versions come from the
    pull request: ``one_line`` keeps a name such as ``x\\n::warning::...``
    from acting as a workflow command in this run, which holds a write
    token."""
    print(one_line(text), file=sys.stderr if err else sys.stdout)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--since", required=True, help="Base branch to compare with, e.g. origin/main.")
    parser.add_argument("--report", required=True, type=Path, help="Where to write the JSON report.")
    parser.add_argument("--github-output", required=True, type=Path, help="$GITHUB_OUTPUT.")
    args = parser.parse_args(argv)
    try:
        report = run_bump(args.since)
    except GitDiffError as exc:
        _say(f"git could not compare with {args.since}: {exc}", err=True)
        return 2
    data = report.to_json()
    args.report.write_text(json.dumps(data, indent=1), encoding="utf-8")
    with args.github_output.open("a", encoding="utf-8") as fh:
        fh.write(f"bumped={len(data['bumped'])}\n")
        fh.write(f"by_hand={len(data['by_hand'])}\n")
        fh.write(f"update_branch={len(data['update_branch'])}\n")
        fh.write(f"linked={len(data['linked'])}\n")
    for item in data["bumped"]:
        _say(f"{item['path']}: {item['from']} -> {item['to']}")
    for item in data["by_hand"]:
        _say(f"{item['path']}: version {item['version']!r} is not a plain X.Y.Z (set by hand)")
    for item in data["update_branch"]:
        _say(f"{item['path']}: {args.since} is at {item['target_version']}; bring it in first")
    for item in data["linked"]:
        _say(f"{item['path']}: {item['reason']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
