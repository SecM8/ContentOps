# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0

"""GitHub Actions annotations for lint findings.

A workflow-command line such as
``::error file=detections/x.yml,line=7,title=KQL001::message`` makes
GitHub show the finding on that file in the pull request diff, not only
in the job log. ``contentops lint`` prints one next to each selected
finding when it runs inside Actions (``--annotations auto``).

Escaping follows GitHub's workflow-command rules: ``%``, CR and LF in
the message; additionally ``:`` and ``,`` in property values. Escaping
CR / LF also means no finding text can start a second command line.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path

from contentops.lint.kql import LintFinding

ANNOTATION_MODES: tuple[str, ...] = ("auto", "on", "off")

_COMMANDS = {"error": "error", "warning": "warning", "info": "notice"}


def _escape_data(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_property(text: str) -> str:
    return _escape_data(text).replace(":", "%3A").replace(",", "%2C")


def _display_path(path: Path, repo_root: Path) -> str:
    try:
        return path.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def format_annotation(path: Path, finding: LintFinding, *, repo_root: Path) -> str:
    """One workflow-command line for ``finding`` on ``path``."""
    command = _COMMANDS.get(finding.severity, "notice")
    properties = [f"file={_escape_property(_display_path(path, repo_root))}"]
    if finding.line is not None:
        properties.append(f"line={finding.line}")
    properties.append(f"title={_escape_property(finding.rule_id)}")
    return f"::{command} {','.join(properties)}::{_escape_data(finding.message)}"


# GitHub keeps the first 10 annotations of each level (error, warning,
# notice) per step and drops the rest without a word.
ANNOTATION_LIMIT = 10
# Within a level, these rule families go first: a broken file, the
# query, the deployment's own rules, the payload; then the rest (META).
_PRIORITY_PREFIXES = ("ENVELOPE", "KQL", "CUSTOM", "PAYLOAD")
_LEVELS = ("error", "warning", "notice")


def _priority(item: tuple[Path, LintFinding]) -> int:
    rule_id = item[1].rule_id
    for rank, prefix in enumerate(_PRIORITY_PREFIXES):
        if rule_id.startswith(prefix):
            return rank
    return len(_PRIORITY_PREFIXES)


def select_annotations(
    items: Iterable[tuple[Path, LintFinding]], *, limit: int = ANNOTATION_LIMIT,
) -> tuple[list[tuple[Path, LintFinding]], dict[str, int]]:
    """The annotations to print, most important first, within GitHub's
    limit, and how many were left out per level.

    Errors before warnings before notices; within a level ENVELOPE, KQL,
    CUSTOM and PAYLOAD findings before the rest, otherwise in output
    order. When anything is left out, one notice slot is kept free for
    the line that says so (``omitted_notice``)."""
    by_level: dict[str, list[tuple[Path, LintFinding]]] = {level: [] for level in _LEVELS}
    for item in items:
        by_level[_COMMANDS.get(item[1].severity, "notice")].append(item)
    for level in _LEVELS:
        by_level[level].sort(key=_priority)  # stable: output order within a rank
    caps = {level: limit for level in _LEVELS}
    if any(len(by_level[level]) > limit for level in _LEVELS):
        caps["notice"] = limit - 1
    kept: list[tuple[Path, LintFinding]] = []
    omitted: dict[str, int] = {}
    for level in _LEVELS:
        kept += by_level[level][:caps[level]]
        if len(by_level[level]) > caps[level]:
            omitted[level] = len(by_level[level]) - caps[level]
    return kept, omitted


def omitted_notice(omitted: Mapping[str, int], *, limit: int = ANNOTATION_LIMIT) -> str:
    """One notice line for the annotations ``select_annotations`` left out."""
    parts = ", ".join(f"{n} {level}" for level, n in omitted.items())
    return (
        f"::notice title=contentops lint::{sum(omitted.values())} more finding(s) not "
        f"annotated ({parts}): GitHub keeps {limit} annotations of each level per step. "
        "The job log and the run summary list every finding."
    )


def annotations_enabled(mode: str, environ: Mapping[str, str]) -> bool:
    """``auto`` means on inside GitHub Actions (``GITHUB_ACTIONS=true``)."""
    if mode == "on":
        return True
    if mode == "off":
        return False
    return environ.get("GITHUB_ACTIONS", "").strip().lower() == "true"


__all__ = [
    "ANNOTATION_LIMIT",
    "ANNOTATION_MODES",
    "annotations_enabled",
    "format_annotation",
    "omitted_notice",
    "select_annotations",
]
