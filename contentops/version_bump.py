# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0

"""Which changed detections need a new version, and the bump itself.

One set of rules for the CI gate (``scripts/check_version_bump.py``) and for
``contentops version-bump`` (run by the pull-request bot and by authors): a
detection envelope under ``detections/`` whose content changed since the
base, and whose ``version`` did not, needs a new version.

* The envelope is YAML-parsed on both sides and compared without its
  ``version``, so a cosmetic edit (whitespace, key order, comments, line
  endings) needs none.
* A changed playbook sidecar (``.workflow.json``) counts as a change to the
  envelope that loads it (``payload.definitionFile``, else
  ``<envelope stem>.workflow.json``).
* A renamed envelope is compared with its old path.
* New and deleted files, files that do not parse and files without a
  version are exempt (``validate`` reports files that do not parse).
* A symbolic link is never followed, so a working file outside the
  checkout is never read or rewritten. A changed envelope that is, or
  loads, a link is reported instead (``linked``): deployment would load
  what it points to, so the CI check fails until the file itself is there.

The bump raises the patch number in place (:func:`bump_patch_in_text`), so a
file keeps its comments, layout and line endings. A version that is not a
plain ``X.Y.Z`` is reported, never rewritten.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from contentops.utils.git_diff import GitDiffError, _file_name, _git_bytes, merge_base, repo_root
from contentops.utils.version_text import bump_patch_in_text

DETECTIONS_ROOT = "detections/"
SIDECAR_SUFFIX = ".workflow.json"


@dataclass(frozen=True)
class NeededBump:
    """A changed envelope whose version did not change, or (``linked``) one
    that is, or loads, a symbolic link: never followed, so it can only be
    fixed by putting the file itself there."""

    path: str  # repository path now (POSIX)
    base_path: str  # repository path at the base (differs after a rename)
    version: str
    reason: str
    rule_id: str
    linked: bool = False


@dataclass(frozen=True)
class BumpResult:
    path: str
    rule_id: str
    old: str
    new: str | None  # None: not a plain X.Y.Z, to be set by hand


@dataclass(frozen=True)
class BehindTarget:
    """A changed envelope that the target branch also gave a new version
    since this branch started. Bumping from the branch's start could land
    on the target's version, which the version check then refuses; the
    target branch has to be brought in first."""

    path: str
    rule_id: str
    version: str
    target_version: str


@dataclass(frozen=True)
class BumpReport:
    target: str
    bumped: list[BumpResult]
    by_hand: list[BumpResult]
    update_branch: list[BehindTarget]
    linked: list[NeededBump] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {
            "base": self.target,
            "bumped": [{"path": r.path, "id": r.rule_id, "from": r.old, "to": r.new}
                       for r in self.bumped],
            "by_hand": [{"path": r.path, "id": r.rule_id, "version": r.old} for r in self.by_hand],
            "update_branch": [
                {"path": b.path, "id": b.rule_id, "version": b.version, "target_version": b.target_version}
                for b in self.update_branch
            ],
            "linked": [{"path": n.path, "id": n.rule_id, "reason": n.reason} for n in self.linked],
        }


# ---------------------------------------------------------------------------
# The rules (shared with the CI gate)
# ---------------------------------------------------------------------------

def parse_doc(text: str) -> dict | None:
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    return doc if isinstance(doc, dict) else None


def requires_bump(head_text: str, base_text: str) -> str | None:
    """A reason if ``head_text`` changed from ``base_text`` without a new
    version, else ``None``.

    Both sides are YAML-parsed and compared without ``version`` by ``dict``
    equality, which ignores key order, indentation, comments and line
    endings: a cosmetic-only edit needs no bump. Unparseable input is
    exempt; the validate step owns that failure."""
    head_doc = parse_doc(head_text)
    base_doc = parse_doc(base_text)
    if head_doc is None or base_doc is None:
        return None
    head_body = {k: v for k, v in head_doc.items() if k != "version"}
    base_body = {k: v for k, v in base_doc.items() if k != "version"}
    if head_body == base_body:
        return None
    head_v = head_doc.get("version")
    base_v = base_doc.get("version")
    if head_v is None or base_v is None:
        return None
    if str(head_v) == str(base_v):
        return f"version unchanged ({head_v}) but content changed"
    return None


def definition_file(yml_path: str, doc: dict | None) -> str:
    """The sidecar an envelope loads: its ``payload.definitionFile`` next to
    it, else ``<envelope stem>.workflow.json`` (repository paths)."""
    payload = doc.get("payload") if isinstance(doc, dict) else None
    name = payload.get("definitionFile") if isinstance(payload, dict) else None
    folder = yml_path.rsplit("/", 1)[0] if "/" in yml_path else ""
    if isinstance(name, str) and name:
        return f"{folder}/{name}" if folder else name
    return yml_path.rsplit(".", 1)[0] + SIDECAR_SUFFIX


# ---------------------------------------------------------------------------
# Git and files
# ---------------------------------------------------------------------------

def _show(top: Path, ref: str, path: str) -> str | None:
    """``path`` at ``ref``, or None when it did not exist there (new file).

    Line endings come back as ``\\n``, as :func:`_read` reads a working
    file, so CRLF on one side only is never a change (a sidecar is
    compared as text)."""
    try:
        text = _git_bytes(top, "show", f"{ref}:{path}").decode("utf-8", "replace")
    except GitDiffError:
        return None
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _is_link(top: Path, path: str) -> bool:
    """Whether ``path`` is a symbolic link, lies in a folder that is one
    (anywhere below ``top``), or leaves the checkout (``..`` in a
    ``definitionFile``). A missing file is not."""
    current = top
    for part in PurePosixPath(path).parts:
        current = current / part
        if current.is_symlink():
            return True
    file = top / path
    if not file.exists():
        return False
    try:
        file.resolve(strict=True).relative_to(top.resolve(strict=True))
    except (OSError, ValueError):
        return True
    return False


def _working_file(top: Path, path: str) -> Path | None:
    """The working file at ``path``, or None unless it is a regular file
    inside the checkout.

    A symbolic link is never followed: the bot runs next to its own
    checkout of the tool, and a pull request must not get it to read or
    rewrite a file outside its own. :func:`find_needed_bumps` reports a
    link instead, so it cannot slip past the CI check either."""
    file = top / path
    if _is_link(top, path) or not file.is_file():
        return None
    return file


def _read(top: Path, path: str) -> str | None:
    file = _working_file(top, path)
    if file is None:
        return None
    try:
        return file.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _envelopes_for_sidecar(top: Path, sidecar: str) -> list[str]:
    """Envelopes in the sidecar's folder that load it (working files).

    The file names need not match: ``contentops new --out custom.yml``
    writes ``<id>.workflow.json`` and records it as ``definitionFile``.
    Falls back to ``<sidecar stem>.yml`` when no envelope names it."""
    folder = (top / sidecar).parent
    found: list[str] = []
    if folder.is_dir():
        for candidate in sorted([*folder.glob("*.yml"), *folder.glob("*.yaml")]):
            path = PurePosixPath(candidate.relative_to(top)).as_posix()
            text = _read(top, path)
            if text is not None and definition_file(path, parse_doc(text)) == sidecar:
                found.append(path)
    return found or [sidecar[: -len(SIDECAR_SUFFIX)] + ".yml"]


def _sidecar_text(top: Path, ref: str | None, yml_path: str, doc: dict | None) -> str | None:
    """The sidecar the envelope at ``yml_path`` loads, at ``ref`` (None:
    the working file), or None when there is none."""
    if not yml_path.endswith((".yml", ".yaml")):
        return None
    sidecar = definition_file(yml_path, doc)
    if ref is None:
        return _read(top, sidecar)
    return _show(top, ref, sidecar)


def _name_status(top: Path, *revs: str) -> list[tuple[str, str, str]]:
    """``git diff -M --name-status`` under ``detections/`` as
    ``(status letter, path before, path after)``."""
    out = _git_bytes(top, "diff", "-M", "--name-status", "-z", *revs, "--", DETECTIONS_ROOT)
    tokens = [_file_name(raw) for raw in out.split(b"\0")]
    entries: list[tuple[str, str, str]] = []
    i = 0
    while i < len(tokens) and tokens[i]:
        status = tokens[i][:1]
        if status in ("R", "C"):
            entries.append((status, tokens[i + 1], tokens[i + 2]))
            i += 3
        else:
            entries.append((status, tokens[i + 1], tokens[i + 1]))
            i += 2
    return entries


def _changed_files(top: Path, base: str, *, committed: bool) -> list[tuple[str, str]]:
    """Changed envelopes as ``(path now, path at the base)``.

    ``committed``: the commits since the merge base of ``base`` and HEAD
    (``base...HEAD``), as CI checks a pull request. Otherwise the working
    files against ``base`` itself (staged and unstaged edits included), as
    an author's branch is bumped before or after committing."""
    target = f"{base}...HEAD" if committed else base
    files: set[tuple[str, str]] = set()
    for _status, base_path, path in _name_status(top, target):
        if path.endswith((".yml", ".yaml")):
            files.add((path, base_path))
        elif path.endswith(SIDECAR_SUFFIX):
            files.update((env, env) for env in _envelopes_for_sidecar(top, path))
    return sorted(files)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def _linked(path: str, base_path: str, doc: dict | None, reason: str) -> NeededBump:
    return NeededBump(
        path=path,
        base_path=base_path,
        version=str((doc or {}).get("version", "")),
        reason=reason,
        rule_id=str((doc or {}).get("id") or PurePosixPath(path).stem),
        linked=True,
    )


def find_needed_bumps(
    base: str, *, committed: bool = False, repo: Path | None = None,
) -> list[NeededBump]:
    """The changed envelopes that still have their base version.

    ``base`` is the commit to compare with: CI passes the base branch with
    ``committed=True``; ``contentops version-bump`` passes the merge base
    of the branch. Raises :class:`GitDiffError` when git cannot compare."""
    top = repo_root(repo=repo)
    needed: list[NeededBump] = []
    for path, base_path in _changed_files(top, base, committed=committed):
        if _is_link(top, path):
            needed.append(_linked(
                path, base_path, None,
                "is a symbolic link, or in a folder that is one; put the file itself here",
            ))
            continue
        head_text = _read(top, path)
        if head_text is None:
            continue  # deleted
        head_doc = parse_doc(head_text)
        sidecar = definition_file(path, head_doc)
        if _is_link(top, sidecar):
            needed.append(_linked(
                path, base_path, head_doc,
                f"loads {sidecar}, a symbolic link or a file outside the repository; "
                "put the file itself there",
            ))
            continue
        base_text = _show(top, base, base_path)
        if base_text is None:
            continue  # new
        base_doc = parse_doc(base_text)
        reason = requires_bump(head_text, base_text)
        if reason is None:
            # The envelope itself did not change: a changed sidecar still needs a bump.
            head_sidecar = _sidecar_text(top, None, path, head_doc)
            base_sidecar = _sidecar_text(top, base, base_path, base_doc)
            if (
                head_sidecar is not None and base_sidecar is not None
                and head_sidecar != base_sidecar
                and head_doc is not None and base_doc is not None
                and str(head_doc.get("version")) == str(base_doc.get("version"))
            ):
                reason = (
                    f"version unchanged ({head_doc.get('version')}) but the "
                    f"{SIDECAR_SUFFIX} sidecar changed"
                )
        if reason:
            needed.append(NeededBump(
                path=path,
                base_path=base_path,
                version=str((head_doc or {}).get("version")),
                reason=reason,
                rule_id=str((head_doc or {}).get("id") or PurePosixPath(path).stem),
            ))
    return needed


def apply_bumps(items: list[NeededBump], *, repo: Path | None = None) -> list[BumpResult]:
    """Raise the patch number of each item in its file, keeping the file's
    comments, layout and line endings. A version that is not a plain
    ``X.Y.Z`` is left as it is (``new`` is None)."""
    top = repo_root(repo=repo)
    results: list[BumpResult] = []
    for item in items:
        file = _working_file(top, item.path)
        if file is None:
            continue  # not a regular file inside the checkout: never written
        with open(file, encoding="utf-8", newline="") as fh:
            text = fh.read()
        new_text = bump_patch_in_text(text)
        new_doc: dict[str, Any] = parse_doc(new_text) or {}
        new_version = new_doc.get("version")
        # Only a change YAML itself reads counts: with two `version:` keys
        # YAML keeps the last one while the text bump changes the first, so
        # the version would not change and the bot would bump again forever.
        if new_text == text or new_version is None or str(new_version) == item.version:
            results.append(BumpResult(item.path, item.rule_id, item.version, None))
            continue
        with open(file, "w", encoding="utf-8", newline="") as fh:
            fh.write(new_text)
        results.append(BumpResult(item.path, item.rule_id, item.version, str(new_version)))
    return results


def _version_at(top: Path, ref: str, path: str) -> str | None:
    text = _show(top, ref, path)
    doc = parse_doc(text) if text is not None else None
    version = doc.get("version") if doc else None
    return None if version is None else str(version)


def split_behind_target(
    items: list[NeededBump], target: str, *, base: str | None = None, repo: Path | None = None,
) -> tuple[list[NeededBump], list[BehindTarget]]:
    """Split ``items`` into those safe to bump and those whose version the
    ``target`` branch changed since this branch started (see
    :class:`BehindTarget`).

    ``base`` is where this branch started (default: its merge base with
    ``target``). A detection ``target`` renamed since then is looked up
    under its new name there. "Changed" means its version on ``target``
    differs from its version at ``base``, so an item already bumped on
    this branch is compared the same way."""
    top = repo_root(repo=repo)
    if base is None:
        base = merge_base(target, repo=top)
    moved = {old: new for status, old, new in _name_status(top, base, target) if status == "R"}
    safe: list[NeededBump] = []
    behind: list[BehindTarget] = []
    for item in items:
        target_version = _version_at(top, target, moved.get(item.base_path, item.base_path))
        base_version = _version_at(top, base, item.base_path) or item.version
        if target_version is not None and target_version != base_version:
            behind.append(BehindTarget(item.path, item.rule_id, item.version, target_version))
        else:
            safe.append(item)
    return safe, behind


def _already_bumped(top: Path, base: str, skip: set[str]) -> list[NeededBump]:
    """Changed envelopes whose version already differs from ``base`` (raised
    by hand or by an earlier run). They need no bump, but the target branch
    can have changed them too: the same version could then mean two
    different contents after the merge."""
    found: list[NeededBump] = []
    for path, base_path in _changed_files(top, base, committed=False):
        if path in skip or _is_link(top, path):
            continue
        head_text = _read(top, path)
        base_text = _show(top, base, base_path)
        head_doc = parse_doc(head_text) if head_text is not None else None
        base_doc = parse_doc(base_text) if base_text is not None else None
        if head_doc is None or base_doc is None:
            continue  # new, deleted or not parseable
        head_v, base_v = head_doc.get("version"), base_doc.get("version")
        if head_v is None or base_v is None or str(head_v) == str(base_v):
            continue
        found.append(NeededBump(
            path=path,
            base_path=base_path,
            version=str(head_v),
            reason="already has a new version",
            rule_id=str(head_doc.get("id") or PurePosixPath(path).stem),
        ))
    return found


def run_bump(target: str, *, check: bool = False, repo: Path | None = None) -> BumpReport:
    """Bump the detections this branch changed since it left ``target``.

    ``check`` only reports (``bumped`` then lists what would be bumped,
    with ``new`` None). Raises :class:`GitDiffError` when git cannot find
    the branch point or compare."""
    top = repo_root(repo=repo)
    base = merge_base(target, repo=top)
    needed = find_needed_bumps(base, committed=False, repo=top)
    linked = [n for n in needed if n.linked]
    safe, behind = split_behind_target(
        [n for n in needed if not n.linked], target, base=base, repo=top,
    )
    # A detection already bumped here (by hand) that the target branch also
    # changed: bring the target in first, then it gets the next version.
    _, bumped_behind = split_behind_target(
        _already_bumped(top, base, {n.path for n in needed}), target, base=base, repo=top,
    )
    behind.extend(bumped_behind)
    if check:
        pending = [BumpResult(n.path, n.rule_id, n.version, None) for n in safe]
        return BumpReport(target, pending, [], behind, linked)
    results = apply_bumps(safe, repo=top)
    return BumpReport(
        target,
        [r for r in results if r.new is not None],
        [r for r in results if r.new is None],
        behind,
        linked,
    )


__all__ = [
    "BehindTarget",
    "BumpReport",
    "BumpResult",
    "NeededBump",
    "apply_bumps",
    "definition_file",
    "find_needed_bumps",
    "parse_doc",
    "requires_bump",
    "run_bump",
    "split_behind_target",
]
