# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0

"""Tests for the changed-since git-diff helper."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from contentops.core.asset import Asset
from contentops.utils.git_diff import GitDiffError, base_has_detections, changed_paths, untracked_paths


def _run(args: list[str], cwd: Path) -> None:
    subprocess.run(args, cwd=cwd, check=True, capture_output=True)


def _init_repo(tmp_path: Path) -> Path:
    """Bootstrap a tiny repo with one initial commit on `main`."""
    if shutil.which("git") is None:
        pytest.skip("git not available on PATH")
    repo = tmp_path / "repo"
    repo.mkdir()
    _run(["git", "init", "-q", "-b", "main"], repo)
    _run(["git", "config", "user.email", "t@example.com"], repo)
    _run(["git", "config", "user.name", "test"], repo)
    _run(["git", "config", "commit.gpgsign", "false"], repo)
    (repo / "base.txt").write_text("seed")
    _run(["git", "add", "."], repo)
    _run(["git", "commit", "-q", "-m", "seed"], repo)
    return repo


def test_unchanged_repo_returns_empty(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    assert changed_paths("HEAD", repo=repo) == set()


def test_committed_change_is_detected(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    _run(["git", "checkout", "-q", "-b", "feat"], repo)
    (repo / "new.yml").write_text("x: 1")
    _run(["git", "add", "."], repo)
    _run(["git", "commit", "-q", "-m", "add"], repo)

    diff = changed_paths("main", repo=repo)
    assert (repo / "new.yml").resolve() in diff


def test_unstaged_change_is_detected(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    (repo / "base.txt").write_text("changed")
    diff = changed_paths("HEAD", repo=repo)
    assert (repo / "base.txt").resolve() in diff


def test_untracked_file_is_detected(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    (repo / "untracked.yml").write_text("y: 1")
    diff = changed_paths("HEAD", repo=repo)
    assert (repo / "untracked.yml").resolve() in diff


def test_unknown_ref_raises(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    with pytest.raises(GitDiffError):
        changed_paths("does-not-exist", repo=repo)


def test_a_path_name_is_not_accepted_as_a_ref(tmp_path: Path) -> None:
    """``git diff <x>`` reads ``x`` as a path when it is not a revision but
    is the name of a file or folder. A mistyped ref that happens to be a
    folder name would then return "nothing changed" instead of an error,
    and a deploy limited to changes since that ref would apply nothing."""
    repo = _init_repo(tmp_path)
    (repo / "detections").mkdir()
    (repo / "detections" / "rule.yml").write_text("x: 1")
    _run(["git", "add", "."], repo)
    _run(["git", "commit", "-q", "-m", "add a folder"], repo)
    (repo / "detections" / "rule.yml").write_text("x: 2")  # a real change

    with pytest.raises(GitDiffError):
        changed_paths("detections", repo=repo)


def test_a_change_to_a_playbook_definition_alone_selects_the_playbook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A playbook keeps its Logic App definition in a ``.workflow.json``
    next to the envelope. ``--changed-since`` compared only envelope
    paths, so an edit to the definition alone was never deployed. Seen in
    a deployment repo: six of seven edited objects were selected."""
    import json

    import yaml

    from contentops.cli.commands._shared import _filter_changed_since
    from contentops.core.discovery import iter_loaded_assets

    repo = _init_repo(tmp_path)
    pb = repo / "detections" / "sentinel_playbook"
    pb.mkdir(parents=True)
    definition = {"triggers": {"t": {"type": "Request"}}, "actions": {"a": {"type": "Compose", "inputs": "v1"}}}
    (pb / "pb.workflow.json").write_text(json.dumps(definition), encoding="utf-8")
    (pb / "pb.yml").write_text(yaml.safe_dump({
        "id": "pb", "version": "1.0.0", "asset": "sentinel_playbook", "status": "production",
        "payload": {"definitionFile": "pb.workflow.json"},
    }), encoding="utf-8")
    _run(["git", "add", "."], repo)
    _run(["git", "commit", "-q", "-m", "add a playbook"], repo)
    definition["actions"]["a"]["inputs"] = "v2"
    (pb / "pb.workflow.json").write_text(json.dumps(definition), encoding="utf-8")

    monkeypatch.chdir(repo)
    loaded = list(iter_loaded_assets(Path("detections")))
    assert [la.envelope.id for la in _filter_changed_since(loaded, "HEAD")] == ["pb"]


# ---------------------------------------------------------------------------
# base_has_detections: the folders discovery reads
# ---------------------------------------------------------------------------

def _commit_files(root: Path, *rels: str) -> None:
    for rel in rels:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("id: x\n", encoding="utf-8")
    for args in (
        ("init", "-q"), ("config", "user.email", "t@example.com"),
        ("config", "user.name", "t"), ("config", "commit.gpgsign", "false"),
        ("add", "-A"), ("commit", "-q", "--allow-empty", "-m", "base"),
    ):
        subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


@pytest.mark.parametrize(("files", "expected"), [
    (("detections/sentinel_analytic/a.yml",), True),
    (("detections/sentinel_analytic/team/a.yml",), True),
    (("detections/sentinel_analytic/team/deep/a.yml",), True),
    # Discovery reads *.yml only, so a .yaml file is not a detection.
    (("detections/sentinel_analytic/a.yaml", "detections/sentinel_analytic/t/b.yaml"), False),
    (("detections/README.md", "detections/sentinel_analytic/README.md"), False),
    (("detections/samples/sentinel.yml", "detections/templates/t.yml"), False),
    (("detections/sentinel_analytic/templates/t.yml",), False),
    (("detections/sentinel_analytic/samples/team/s.yml",), False),
    (("detections/drift_suppressions.yml", "detections/sentinel_analytic/dependencies.yml"), False),
    (("detections/not_a_kind/a.yml",), False),
])
def test_base_has_detections_counts_what_discovery_reads(
    tmp_path: Path, files: tuple[str, ...], expected: bool,
) -> None:
    _commit_files(tmp_path, *files)
    kinds = [a.value for a in Asset]
    assert base_has_detections("HEAD", "detections", kinds, repo=tmp_path) is expected


def test_base_has_detections_for_one_kind_folder_reads_subfolders(tmp_path: Path) -> None:
    _commit_files(tmp_path, "detections/sentinel_analytic/team/a.yml")
    kinds = [a.value for a in Asset]
    assert base_has_detections("HEAD", "detections/sentinel_analytic", kinds, repo=tmp_path)


# ---------------------------------------------------------------------------
# Paths as git prints them: quoting, encoding, renames, a subfolder cwd
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("quotepath", ["true", "false"])
@pytest.mark.parametrize("name", ["café-rule.yml", "Łódź-rule.yml"])
def test_non_ascii_names_are_returned_as_real_paths(
    tmp_path: Path, name: str, quotepath: str,
) -> None:
    repo = _init_repo(tmp_path)
    _run(["git", "config", "core.quotepath", quotepath], repo)
    committed = repo / "detections" / "sentinel_analytic" / name
    committed.parent.mkdir(parents=True)
    committed.write_text("id: a\n", encoding="utf-8")
    _run(["git", "add", "."], repo)
    _run(["git", "commit", "-q", "-m", "add"], repo)
    untracked = committed.with_name("new-" + name)
    untracked.write_text("id: b\n", encoding="utf-8")
    assert changed_paths("HEAD~1", repo=repo) == {committed.resolve(), untracked.resolve()}
    assert untracked_paths(repo=repo) == frozenset({untracked.resolve()})


def test_a_rename_reports_both_sides(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    source = repo / "overrides" / "snip" / "a.yml"
    source.parent.mkdir(parents=True)
    source.write_text("id: a\nbody: same text that stays\n", encoding="utf-8")
    _run(["git", "add", "."], repo)
    _run(["git", "commit", "-q", "-m", "add"], repo)
    target = repo / "detections" / "moved" / "a.yml"
    target.parent.mkdir(parents=True)
    _run(["git", "mv", str(source), str(target)], repo)
    assert changed_paths("HEAD", repo=repo) == {source.resolve(), target.resolve()}


def test_paths_are_repo_paths_from_a_subfolder(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    work = repo / "work"
    work.mkdir()
    (work / "keep.txt").write_text("x", encoding="utf-8")
    _run(["git", "add", "."], repo)
    _run(["git", "commit", "-q", "-m", "work"], repo)
    edited = repo / "detections" / "sentinel_analytic" / "rule.yml"
    edited.parent.mkdir(parents=True)
    edited.write_text("id: r\n", encoding="utf-8")
    _run(["git", "add", "."], repo)
    _run(["git", "commit", "-q", "-m", "rule"], repo)
    outside = repo / "scratch.txt"
    outside.write_text("x", encoding="utf-8")
    assert changed_paths("HEAD~1", repo=work) == {edited.resolve(), outside.resolve()}
    assert untracked_paths(repo=work) == frozenset({outside.resolve()})


@pytest.mark.skipif(
    sys.platform in ("win32", "darwin"),
    reason="the file system must accept a file name that is not UTF-8",
)
def test_a_non_utf8_name_matches_what_python_lists(tmp_path: Path) -> None:
    # Discovery names files the way Python does (undecodable bytes as
    # surrogate escapes); git's list must name them the same, or a
    # changed file silently reads as unchanged.
    repo = _init_repo(tmp_path)
    folder = repo / "detections" / "sentinel_analytic"
    folder.mkdir(parents=True)
    committed = os.path.join(os.fsencode(folder), b"rule-\xe9.yml")
    with open(committed, "wb") as fh:
        fh.write(b"id: a\n")
    _run(["git", "add", "-A"], repo)
    _run(["git", "commit", "-q", "-m", "base"], repo)
    with open(committed, "ab") as fh:
        fh.write(b"# edited\n")
    with open(os.path.join(os.fsencode(folder), b"new\xff.yml"), "wb") as fh:
        fh.write(b"id: b\n")
    listed = {p.resolve() for p in folder.iterdir()}
    assert changed_paths("HEAD", repo=repo) == listed
    assert untracked_paths(repo=repo) == {p for p in listed if p.name.startswith("new")}
    assert base_has_detections("HEAD", "detections", ["sentinel_analytic"], repo=repo)
