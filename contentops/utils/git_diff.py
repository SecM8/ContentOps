# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0

"""Resolve which files have changed since a git ref.

Used by ``plan`` and ``apply`` to support a "smart deploy" mode that
restricts the action set to assets whose YAML actually changed —
the same idea Sentinel-as-Code Wave 2 calls "smart deployment".

The lookup is intentionally tolerant:

  * If git is unavailable, the ref is unknown, or the call fails for
    any other reason, the function raises ``GitDiffError``. Callers
    should surface a clear message and refuse to filter (rather than
    silently fall back to "no changes" — that would deploy nothing).
  * Paths are returned as absolute, resolved ``Path`` objects so they
    can be compared directly to ``LoadedAsset.path``.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Iterable, Mapping
from pathlib import Path


class GitDiffError(RuntimeError):
    pass


def changed_paths(ref: str, *, repo: Path | None = None) -> set[Path]:
    """Return the set of paths that differ between ``ref`` and the working tree.

    Includes staged, unstaged, and untracked files. Returned paths are
    absolute and resolved.
    """
    git = shutil.which("git")
    if git is None:
        raise GitDiffError("git is not on PATH")

    cwd = (repo or Path.cwd()).resolve()

    # `git diff --name-only <ref>` covers committed + staged + unstaged
    # changes vs. the ref. `git ls-files --others --exclude-standard`
    # covers brand-new untracked files (which a tree diff cannot see).
    # The trailing ``--`` makes git read ``ref`` as a revision only. Without
    # it, a value that is not a revision but names a file or folder is
    # taken as a path, and the diff quietly reports "nothing changed".
    try:
        diff_out = subprocess.run(
            [git, "-C", str(cwd), "diff", "--name-only", ref, "--"],
            capture_output=True, text=True, check=True, timeout=10,
        ).stdout
        untracked_out = subprocess.run(
            [git, "-C", str(cwd), "ls-files", "--others", "--exclude-standard"],
            capture_output=True, text=True, check=True, timeout=10,
        ).stdout
    except subprocess.CalledProcessError as exc:
        msg = (exc.stderr or exc.stdout or "").strip() or str(exc)
        raise GitDiffError(f"git diff failed: {msg}") from exc
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GitDiffError(f"git invocation failed: {exc}") from exc

    paths: set[Path] = set()
    for line in (diff_out + untracked_out).splitlines():
        line = line.strip()
        if not line:
            continue
        paths.add((cwd / line).resolve())
    return paths


def _git(cwd: Path, *args: str) -> str:
    """Run git in ``cwd`` and return stdout (decoded as UTF-8)."""
    git = shutil.which("git")
    if git is None:
        raise GitDiffError("git is not on PATH")
    try:
        return subprocess.run(
            [git, "-C", str(cwd), *args],
            capture_output=True, check=True, timeout=10,
            encoding="utf-8", errors="replace",
        ).stdout
    except subprocess.CalledProcessError as exc:
        msg = (exc.stderr or exc.stdout or "").strip() or str(exc)
        raise GitDiffError(msg) from exc
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GitDiffError(f"git invocation failed: {exc}") from exc


def untracked_paths(*, repo: Path | None = None) -> frozenset[Path]:
    """Untracked, not-ignored files (absolute, resolved)."""
    cwd = (repo or Path.cwd()).resolve()
    out = _git(cwd, "ls-files", "--others", "--exclude-standard")
    return frozenset((cwd / line.strip()).resolve() for line in out.splitlines() if line.strip())


def default_base_ref(
    *, repo: Path | None = None, environ: Mapping[str, str] | None = None,
) -> str:
    """The branch a pull request from this checkout would merge into.

    ``origin/$GITHUB_BASE_REF`` inside a GitHub pull request job, else the
    remote's default branch (``origin/HEAD``), else ``origin/main``."""
    environ = os.environ if environ is None else environ
    base = (environ.get("GITHUB_BASE_REF") or "").strip()
    if base:
        return f"origin/{base}"
    try:
        head = _git((repo or Path.cwd()).resolve(), "symbolic-ref", "--quiet",
                    "refs/remotes/origin/HEAD").strip()
    except GitDiffError:
        head = ""
    prefix = "refs/remotes/"
    return head[len(prefix):] if head.startswith(prefix) else "origin/main"


def merge_base(ref: str, other: str = "HEAD", *, repo: Path | None = None) -> str:
    """Commit where ``other`` branched off ``ref`` (``git merge-base``)."""
    if ref.startswith("-") or other.startswith("-"):
        raise GitDiffError(f"not a revision: {ref!r}")
    out = _git((repo or Path.cwd()).resolve(), "merge-base", ref, other).strip()
    if not out:
        raise GitDiffError(f"no merge base between {ref} and {other}")
    return out


def base_has_detections(
    ref: str, detections_rel: str, kinds: Iterable[str], *, repo: Path | None = None,
) -> bool:
    """True when ``ref`` already holds at least one detection file.

    ``detections_rel`` is the detections path relative to the repository
    root (``detections`` or one kind folder inside it). Only
    ``<kind>/<file>.yml|.yaml`` counts, so READMEs, ``samples/`` and
    ``templates/`` do not."""
    if ref.startswith("-"):
        raise GitDiffError(f"not a revision: {ref!r}")
    kinds = set(kinds)
    rel = detections_rel.strip("/").replace("\\", "/")
    out = _git((repo or Path.cwd()).resolve(), "ls-tree", "-r", "--name-only", ref, "--", rel)
    prefix = rel + "/"
    rel_is_kind = rel.rsplit("/", 1)[-1] in kinds
    for line in out.splitlines():
        if not line.startswith(prefix) or not line.endswith((".yml", ".yaml")):
            continue
        parts = line[len(prefix):].split("/")
        if (len(parts) == 2 and parts[0] in kinds) or (len(parts) == 1 and rel_is_kind):
            return True
    return False


__all__ = [
    "GitDiffError",
    "base_has_detections",
    "changed_paths",
    "default_base_ref",
    "merge_base",
    "untracked_paths",
]
