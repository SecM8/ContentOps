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
from pathlib import Path, PurePosixPath


class GitDiffError(RuntimeError):
    pass


def changed_paths(ref: str, *, repo: Path | None = None) -> set[Path]:
    """Return the set of paths that differ between ``ref`` and the working tree.

    Includes staged, unstaged, and untracked files. Returned paths are
    absolute and resolved.
    """
    cwd = (repo or Path.cwd()).resolve()

    # `git diff --name-only <ref>` covers committed + staged + unstaged
    # changes vs. the ref. `git ls-files --others --exclude-standard`
    # covers brand-new untracked files (which a tree diff cannot see).
    # The trailing ``--`` makes git read ``ref`` as a revision only. Without
    # it, a value that is not a revision but names a file or folder is
    # taken as a path, and the diff quietly reports "nothing changed".
    # ``--no-renames``: a moved file is a change at both ends (a move out
    # of ``overrides/`` into ``detections/`` touches both).
    try:
        top = _toplevel(cwd)
        names = _git_names(top, "diff", "--name-only", "--no-renames", "-z", ref, "--")
    except GitDiffError as exc:
        raise GitDiffError(f"git diff failed: {exc}") from exc
    return set(_repo_paths(top, names)) | set(untracked_paths(repo=top))


def repo_root(*, repo: Path | None = None) -> Path:
    """The root of the git repository that holds ``repo`` (default: cwd)."""
    return _toplevel((repo or Path.cwd()).resolve())


def _toplevel(cwd: Path) -> Path:
    """The repository root. ``git diff`` names files from there, so a
    path joined to a subfolder would point at the wrong place."""
    return Path(_file_name(_git_bytes(cwd, "rev-parse", "--show-toplevel").rstrip(b"\r\n"))).resolve()


def _repo_paths(top: Path, names: Iterable[str]) -> list[Path]:
    """Repository-relative file names as absolute paths."""
    return [(top / name).resolve() for name in names]


def _file_name(raw: bytes) -> str:
    """A file name from git, as Python names that file on this system.

    git prints names as stored bytes. ``os.fsdecode`` turns bytes into
    the same text Python's own listing (``rglob``) uses: on Linux a name
    that is not UTF-8 keeps its bytes as surrogate escapes, so it still
    matches; decoded with replacement characters it would not, and a
    changed file would read as unchanged. Windows stores names as UTF-8
    in git; the fallback keeps any other bytes visible all the same."""
    try:
        return os.fsdecode(raw)
    except UnicodeDecodeError:
        return raw.decode("utf-8", "surrogateescape")


def _git_names(cwd: Path, *args: str) -> list[str]:
    """File names from a NUL-separated (``-z``) git listing."""
    return [_file_name(raw) for raw in _git_bytes(cwd, *args).split(b"\0") if raw]


def _git_bytes(cwd: Path, *args: str) -> bytes:
    """Run git in ``cwd`` and return stdout as bytes.

    ``core.quotepath=off`` keeps non-ASCII file names as they are (git
    otherwise prints them quoted, with octal escapes)."""
    git = shutil.which("git")
    if git is None:
        raise GitDiffError("git is not on PATH")
    try:
        return subprocess.run(
            [git, "-C", str(cwd), "-c", "core.quotepath=off", *args],
            capture_output=True, check=True, timeout=10,
        ).stdout
    except subprocess.CalledProcessError as exc:
        out = exc.stderr or exc.stdout or b""
        msg = out.decode("utf-8", "replace").strip() or str(exc)
        raise GitDiffError(msg) from exc
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GitDiffError(f"git invocation failed: {exc}") from exc


def _git(cwd: Path, *args: str) -> str:
    """Run git in ``cwd`` and return stdout as text (UTF-8, whatever the
    machine's code page). For file names use ``_git_names``."""
    return _git_bytes(cwd, *args).decode("utf-8", "replace")


def untracked_paths(*, repo: Path | None = None) -> frozenset[Path]:
    """Untracked, not-ignored files (absolute, resolved)."""
    top = _toplevel((repo or Path.cwd()).resolve())
    names = _git_names(top, "ls-files", "--others", "--exclude-standard", "-z")
    return frozenset(_repo_paths(top, names))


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
    root (``detections`` or one kind folder inside it). What discovery
    reads counts: a ``.yml`` file anywhere under a kind folder,
    subfolders included. READMEs, ``.yaml`` files, ``samples/``,
    ``templates/`` and the control files discovery skips do not."""
    from contentops.core.discovery import is_skipped_path

    if ref.startswith("-"):
        raise GitDiffError(f"not a revision: {ref!r}")
    kinds = set(kinds)
    rel = detections_rel.replace("\\", "/").strip("/")
    if rel in ("", "."):
        rel = ""
    names = _git_names(
        (repo or Path.cwd()).resolve(), "ls-tree", "-r", "--name-only", "-z", ref, "--", rel or ".",
    )
    prefix = rel + "/" if rel else ""
    rel_is_kind = rel.rsplit("/", 1)[-1] in kinds
    for line in names:
        if not line.startswith(prefix) or not line.endswith(".yml"):
            continue
        parts = line[len(prefix):].split("/")
        in_kind = rel_is_kind or (len(parts) >= 2 and parts[0] in kinds)
        if in_kind and not is_skipped_path(PurePosixPath(*parts)):
            return True
    return False


__all__ = [
    "GitDiffError",
    "base_has_detections",
    "changed_paths",
    "default_base_ref",
    "merge_base",
    "repo_root",
    "untracked_paths",
]
