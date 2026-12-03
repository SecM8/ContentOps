# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0

"""``contentops version-bump``: raise the version of the changed detections.

It applies exactly the rules of the CI gate (``scripts/check_version_bump.py``):
a detection whose content changed since the base, and whose version did not,
gets the next patch version. Already bumped, cosmetic-only, new and deleted
files are left alone, so running it twice changes nothing. The pull-request
bot (``.github/workflows/version-bump.yml``) runs it for authors who do not
run ``contentops`` themselves. The v2 conftest runs each test in ``tmp_path``.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from contentops.cli import cli
from contentops.utils.version_text import bump_patch_in_text

SCRIPTS_DIR = Path(__file__).resolve().parents[2] / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import check_version_bump as cvb  # noqa: E402

_RULE = """\
id: my-rule
version: 1.0.0
asset: sentinel_analytic
status: production
payload:
  displayName: My Rule
  query: SecurityEvent | take 1
"""


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True)


def _repo(root: Path, files: dict[str, str]) -> Path:
    """A repo with ``files`` committed on ``main`` and a branch ``change``."""
    _git(root, "init", "-q", "-b", "main")
    _git(root, "config", "user.email", "test@example.com")
    _git(root, "config", "user.name", "test")
    _git(root, "config", "commit.gpgsign", "false")
    _git(root, "config", "core.autocrlf", "false")
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))
    _git(root, "add", ".")
    _git(root, "commit", "-q", "-m", "base")
    _git(root, "switch", "-q", "-c", "change")
    return root


_RULE_PATH = "detections/sentinel_analytic/my-rule.yml"


def _bump(*args: str):
    return CliRunner().invoke(cli, ["version-bump", "--since", "main", *args])


def _version(path: Path) -> str:
    return str(yaml.safe_load(path.read_text(encoding="utf-8"))["version"])


def _edit_query(path: Path) -> None:
    path.write_bytes(path.read_bytes().replace(b"take 1", b"take 2"))


# ---------------------------------------------------------------------------
# What gets bumped
# ---------------------------------------------------------------------------

def test_a_changed_rule_gets_the_next_patch_version_once(tmp_path: Path) -> None:
    _repo(tmp_path, {_RULE_PATH: _RULE})
    rule = tmp_path / _RULE_PATH
    _edit_query(rule)
    result = _bump()
    assert result.exit_code == 0, result.output
    assert _version(rule) == "1.0.1"
    assert "my-rule.yml: 1.0.0 -> 1.0.1" in result.output
    again = _bump()
    assert again.exit_code == 0, again.output
    assert _version(rule) == "1.0.1"


def test_a_committed_change_is_bumped_too(tmp_path: Path) -> None:
    _repo(tmp_path, {_RULE_PATH: _RULE})
    rule = tmp_path / _RULE_PATH
    _edit_query(rule)
    _git(tmp_path, "commit", "-q", "-am", "edit")
    result = _bump()
    assert result.exit_code == 0, result.output
    assert _version(rule) == "1.0.1"


def test_a_rule_bumped_by_hand_is_left_alone(tmp_path: Path) -> None:
    _repo(tmp_path, {_RULE_PATH: _RULE})
    rule = tmp_path / _RULE_PATH
    rule.write_text(_RULE.replace("take 1", "take 2").replace("1.0.0", "2.0.0"), encoding="utf-8")
    result = _bump()
    assert result.exit_code == 0, result.output
    assert _version(rule) == "2.0.0"


def test_a_cosmetic_edit_is_left_alone(tmp_path: Path) -> None:
    _repo(tmp_path, {_RULE_PATH: _RULE})
    rule = tmp_path / _RULE_PATH
    rule.write_text(_RULE.replace("status: production", "status: production   # note") + "\n", encoding="utf-8")
    result = _bump()
    assert result.exit_code == 0, result.output
    assert _version(rule) == "1.0.0"


def test_new_and_deleted_rules_are_left_alone(tmp_path: Path) -> None:
    other = "detections/sentinel_analytic/other.yml"
    _repo(tmp_path, {_RULE_PATH: _RULE, other: _RULE.replace("my-rule", "other")})
    (tmp_path / other).unlink()
    new = tmp_path / "detections" / "sentinel_analytic" / "new.yml"
    new.write_text(_RULE.replace("my-rule", "new"), encoding="utf-8")
    result = _bump()
    assert result.exit_code == 0, result.output
    assert _version(new) == "1.0.0"


def test_a_renamed_rule_with_an_edit_is_bumped_against_its_old_version(tmp_path: Path) -> None:
    _repo(tmp_path, {_RULE_PATH: _RULE})
    _git(tmp_path, "mv", _RULE_PATH, "detections/sentinel_analytic/new-name.yml")
    renamed = tmp_path / "detections" / "sentinel_analytic" / "new-name.yml"
    _edit_query(renamed)
    _git(tmp_path, "commit", "-q", "-am", "rename and edit")
    result = _bump()
    assert result.exit_code == 0, result.output
    assert _version(renamed) == "1.0.1"


@pytest.mark.parametrize("envelope_name", ["pb-one.yml", "custom.yml"], ids=["same-name", "other-name"])
def test_a_changed_playbook_sidecar_bumps_its_envelope(tmp_path: Path, envelope_name: str) -> None:
    folder = "detections/sentinel_playbook"
    _repo(tmp_path, {
        f"{folder}/{envelope_name}": (
            "id: pb-one\nversion: 1.0.0\nasset: sentinel_playbook\nstatus: production\n"
            "payload:\n  definitionFile: pb-one.workflow.json\n"
        ),
        f"{folder}/pb-one.workflow.json": '{"actions": {"a": "v1"}}',
    })
    (tmp_path / folder / "pb-one.workflow.json").write_text('{"actions": {"a": "v2"}}', encoding="utf-8")
    result = _bump()
    assert result.exit_code == 0, result.output
    assert _version(tmp_path / folder / envelope_name) == "1.0.1"


def test_an_unchanged_crlf_sidecar_is_not_a_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Git gives the sidecar's CRLF as is; the working file is read as text.
    # Line endings alone must not count, in the CI check or in the bump.
    folder = "detections/sentinel_playbook"
    envelope = (
        "id: pb-one\nversion: 1.0.0\nasset: sentinel_playbook\nstatus: production\n"
        "payload:\n  definitionFile: pb-one.workflow.json\n"
    )
    _repo(tmp_path, {
        f"{folder}/pb-one.yml": envelope,
        f"{folder}/pb-one.workflow.json": '{\r\n  "actions": {"a": "v1"}\r\n}\r\n',
    })
    (tmp_path / folder / "pb-one.yml").write_bytes((envelope + "# reviewed\n").encode("utf-8"))
    _git(tmp_path, "commit", "-q", "-am", "comment only")
    monkeypatch.chdir(tmp_path)
    assert cvb.main("main") == 0
    result = _bump()
    assert result.exit_code == 0, result.output
    assert _version(tmp_path / folder / "pb-one.yml") == "1.0.0"


def test_windows_line_endings_are_kept(tmp_path: Path) -> None:
    _repo(tmp_path, {_RULE_PATH: _RULE})
    rule = tmp_path / _RULE_PATH
    rule.write_bytes(_RULE.replace("take 1", "take 2").replace("\n", "\r\n").encode("utf-8"))
    result = _bump()
    assert result.exit_code == 0, result.output
    data = rule.read_bytes()
    assert b"version: 1.0.1\r\n" in data
    assert b"\n" not in data.replace(b"\r\n", b"")


def test_a_version_that_is_not_x_y_z_is_reported_not_rewritten(tmp_path: Path) -> None:
    _repo(tmp_path, {_RULE_PATH: _RULE.replace("version: 1.0.0", "version: 1.0.0-rc1")})
    rule = tmp_path / _RULE_PATH
    _edit_query(rule)
    before = rule.read_bytes()
    result = _bump()
    assert result.exit_code == 1, result.output
    assert rule.read_bytes() == before
    assert "my-rule.yml" in result.output and "by hand" in result.output


def test_bump_patch_in_text_keeps_crlf() -> None:
    assert bump_patch_in_text("id: a\r\nversion: 1.2.3\r\n") == "id: a\r\nversion: 1.2.4\r\n"
    assert bump_patch_in_text("version: '1.2.3'  # x\r\n") == "version: '1.2.4'  # x\r\n"


# ---------------------------------------------------------------------------
# Options and agreement with the CI gate
# ---------------------------------------------------------------------------

def test_check_reports_without_writing(tmp_path: Path) -> None:
    _repo(tmp_path, {_RULE_PATH: _RULE})
    rule = tmp_path / _RULE_PATH
    _edit_query(rule)
    result = _bump("--check")
    assert result.exit_code == 1, result.output
    assert "my-rule.yml" in result.output
    assert _version(rule) == "1.0.0"


def test_json_lists_the_bumped_rules(tmp_path: Path) -> None:
    _repo(tmp_path, {_RULE_PATH: _RULE})
    _edit_query(tmp_path / _RULE_PATH)
    result = _bump("--json")
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    assert report["bumped"] == [
        {"path": _RULE_PATH, "id": "my-rule", "from": "1.0.0", "to": "1.0.1"},
    ]
    assert report["by_hand"] == []


def test_an_unknown_base_is_a_clear_error(tmp_path: Path) -> None:
    _repo(tmp_path, {_RULE_PATH: _RULE})
    result = CliRunner().invoke(cli, ["version-bump", "--since", "no-such-ref"])
    assert result.exit_code != 0
    assert "git fetch" in result.output


def test_after_the_bump_the_ci_check_passes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _repo(tmp_path, {_RULE_PATH: _RULE})
    _edit_query(tmp_path / _RULE_PATH)
    _git(tmp_path, "commit", "-q", "-am", "edit")
    monkeypatch.chdir(tmp_path)
    assert cvb.main("main") == 1
    assert _bump().exit_code == 0
    _git(tmp_path, "commit", "-q", "-am", "bump")
    assert cvb.main("main") == 0


@pytest.mark.parametrize(("bot", "expected"), [
    ("true", "The version-bump bot adds this"),
    ("", "contentops version-bump"),
])
def test_the_ci_message_says_who_bumps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    bot: str, expected: str,
) -> None:
    _repo(tmp_path, {_RULE_PATH: _RULE})
    _edit_query(tmp_path / _RULE_PATH)
    _git(tmp_path, "commit", "-q", "-am", "edit")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CONTENTOPS_VERSION_BUMP_BOT", bot)
    assert cvb.main("main") == 1
    assert expected in capsys.readouterr().err


def test_the_ci_message_says_what_to_do_when_the_bot_does_not_come(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    # The bot can be held up (its push refused by a repository rule, the
    # base branch moved, a version that is not X.Y.Z): an author told to
    # wait must also learn what to do when nothing comes.
    _repo(tmp_path, {_RULE_PATH: _RULE})
    _edit_query(tmp_path / _RULE_PATH)
    _git(tmp_path, "commit", "-q", "-am", "edit")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CONTENTOPS_VERSION_BUMP_BOT", "true")
    assert cvb.main("main") == 1
    err = capsys.readouterr().err
    assert "No commit or comment from the bot after a few minutes?" in err
    assert "by hand" in err


# ---------------------------------------------------------------------------
# The target branch moved on (review on #471)
# ---------------------------------------------------------------------------

def _main_changes_the_rule_meanwhile(root: Path) -> None:
    """On main, someone else changes the same rule and bumps it to 1.0.1."""
    _git(root, "switch", "-q", "main")
    rule = root / _RULE_PATH
    rule.write_bytes(_RULE.replace("version: 1.0.0", "version: 1.0.1")
                     .replace("status: production", "status: experimental").encode("utf-8"))
    _git(root, "commit", "-q", "-am", "main: change the rule's status")
    _git(root, "switch", "-q", "change")


def test_a_rule_main_changed_meanwhile_is_reported_not_bumped(tmp_path: Path) -> None:
    # Bumping to 1.0.1 from the branch's start would collide with main's 1.0.1:
    # the merged result fails the version check and the bot could not repair it.
    _repo(tmp_path, {_RULE_PATH: _RULE})
    rule = tmp_path / _RULE_PATH
    _edit_query(rule)
    _git(tmp_path, "commit", "-q", "-am", "edit")
    _main_changes_the_rule_meanwhile(tmp_path)
    result = _bump("--json")
    assert result.exit_code == 1, result.output
    report = json.loads(result.output)
    assert report["bumped"] == []
    assert report["update_branch"] == [
        {"path": _RULE_PATH, "id": "my-rule", "version": "1.0.0", "target_version": "1.0.1"},
    ]
    assert _version(rule) == "1.0.0"


def test_after_bringing_in_main_the_bump_follows_mains_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _repo(tmp_path, {_RULE_PATH: _RULE})
    rule = tmp_path / _RULE_PATH
    _edit_query(rule)
    _git(tmp_path, "commit", "-q", "-am", "edit")
    _main_changes_the_rule_meanwhile(tmp_path)
    _git(tmp_path, "merge", "-q", "--no-edit", "main")
    result = _bump()
    assert result.exit_code == 0, result.output
    assert _version(rule) == "1.0.2"
    _git(tmp_path, "commit", "-q", "-am", "bump")
    monkeypatch.chdir(tmp_path)
    assert cvb.main("main") == 0


def _edit_and_bump_by_hand(root: Path) -> Path:
    rule = root / _RULE_PATH
    rule.write_bytes(_RULE.replace("take 1", "take 2").replace("version: 1.0.0", "version: 1.0.1")
                     .encode("utf-8"))
    _git(root, "commit", "-q", "-am", "edit and bump by hand")
    return rule


def test_a_rule_bumped_by_hand_that_main_also_changed_is_reported(tmp_path: Path) -> None:
    # The author raised the version by hand to 1.0.1 while main gave the
    # same rule another change at 1.0.1: after the merge two different
    # contents would share one version, and no check would notice.
    _repo(tmp_path, {_RULE_PATH: _RULE})
    rule = _edit_and_bump_by_hand(tmp_path)
    _main_changes_the_rule_meanwhile(tmp_path)
    result = _bump("--json")
    assert result.exit_code == 1, result.output
    report = json.loads(result.output)
    assert report["bumped"] == []
    assert report["update_branch"] == [
        {"path": _RULE_PATH, "id": "my-rule", "version": "1.0.1", "target_version": "1.0.1"},
    ]
    assert _version(rule) == "1.0.1"


def test_a_rule_bumped_by_hand_gets_the_next_version_after_bringing_in_main(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _repo(tmp_path, {_RULE_PATH: _RULE})
    rule = _edit_and_bump_by_hand(tmp_path)
    _main_changes_the_rule_meanwhile(tmp_path)
    _git(tmp_path, "merge", "-q", "--no-edit", "main")
    result = _bump("--json")
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["update_branch"] == []
    assert _version(rule) == "1.0.2"
    _git(tmp_path, "commit", "-q", "-am", "bump")
    monkeypatch.chdir(tmp_path)
    assert cvb.main("main") == 0


def test_a_rule_bumped_by_hand_is_not_reported_when_main_left_it_alone(tmp_path: Path) -> None:
    _repo(tmp_path, {_RULE_PATH: _RULE})
    _edit_and_bump_by_hand(tmp_path)
    result = _bump("--json")
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["update_branch"] == []


def test_a_rule_main_renamed_and_changed_meanwhile_is_reported_not_bumped(tmp_path: Path) -> None:
    # Main moved the rule to a new name and raised it to 1.0.1. Looked up by
    # its old name only, the rule would seem untouched there and get 1.0.1
    # from this branch too: the same collision as above.
    _repo(tmp_path, {_RULE_PATH: _RULE})
    rule = tmp_path / _RULE_PATH
    _edit_query(rule)
    _git(tmp_path, "commit", "-q", "-am", "edit")
    _git(tmp_path, "switch", "-q", "main")
    _git(tmp_path, "mv", _RULE_PATH, "detections/sentinel_analytic/my-rule-renamed.yml")
    (tmp_path / "detections/sentinel_analytic/my-rule-renamed.yml").write_bytes(
        _RULE.replace("version: 1.0.0", "version: 1.0.1")
        .replace("status: production", "status: experimental").encode("utf-8"))
    _git(tmp_path, "commit", "-q", "-am", "main: rename and change the rule")
    _git(tmp_path, "switch", "-q", "change")
    result = _bump("--json")
    assert result.exit_code == 1, result.output
    report = json.loads(result.output)
    assert report["bumped"] == []
    assert report["update_branch"] == [
        {"path": _RULE_PATH, "id": "my-rule", "version": "1.0.0", "target_version": "1.0.1"},
    ]
    assert _version(rule) == "1.0.0"


# ---------------------------------------------------------------------------
# Trust: the bot runs next to its own checkout of the tool
# ---------------------------------------------------------------------------

def _can_symlink(folder: Path) -> bool:
    link = folder / "symlink-probe"
    try:
        link.symlink_to(folder / "symlink-probe-target")
    except (OSError, NotImplementedError):
        return False
    link.unlink()
    return True


def test_a_detection_turned_into_a_link_is_never_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # A pull request turns a detection into a link to a file outside its
    # checkout (as the bot lays them out: pr/ next to tool/). That file must
    # be neither read nor rewritten, and the link must not slip past the CI
    # check either: deployment would load what it points to.
    if not _can_symlink(tmp_path):
        pytest.skip("this system cannot create symbolic links")
    repo = tmp_path / "pr"
    repo.mkdir()
    _repo(repo, {_RULE_PATH: _RULE})
    outside = tmp_path / "tool" / "victim.yml"
    outside.parent.mkdir()
    outside.write_bytes(_RULE.replace("take 1", "take 2").encode("utf-8"))
    before = outside.read_bytes()
    rule = repo / _RULE_PATH
    rule.unlink()
    rule.symlink_to(Path("..", "..", "..", "tool", "victim.yml"))
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "link")
    monkeypatch.chdir(repo)
    result = _bump("--json")
    assert result.exit_code == 1, result.output
    report = json.loads(result.output)
    assert report["bumped"] == []
    assert [item["path"] for item in report["linked"]] == [_RULE_PATH]
    assert outside.read_bytes() == before
    assert cvb.main("main") == 1
    assert "symbolic link" in capsys.readouterr().err


def test_a_detection_folder_turned_into_a_link_is_never_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    # The folder, not the file, becomes a link, here to another folder of the
    # same repository: the file it now reaches stays inside the checkout, but
    # it is not the detection, and must be neither bumped nor let through.
    if not _can_symlink(tmp_path):
        pytest.skip("this system cannot create symbolic links")
    _repo(tmp_path, {
        _RULE_PATH: _RULE,
        "elsewhere/my-rule.yml": _RULE.replace("take 1", "take 2"),
    })
    folder = tmp_path / "detections" / "sentinel_analytic"
    (folder / "my-rule.yml").unlink()
    folder.rmdir()
    folder.symlink_to(Path("..", "elsewhere"), target_is_directory=True)
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "link the folder")
    elsewhere = tmp_path / "elsewhere" / "my-rule.yml"
    before = elsewhere.read_bytes()
    monkeypatch.chdir(tmp_path)
    result = _bump("--json")
    assert result.exit_code == 1, result.output
    report = json.loads(result.output)
    assert report["bumped"] == []
    assert [item["path"] for item in report["linked"]] == [_RULE_PATH]
    assert elsewhere.read_bytes() == before
    assert cvb.main("main") == 1
    assert "symbolic link" in capsys.readouterr().err


def test_a_sidecar_turned_into_a_link_fails_the_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    # The same through a playbook's sidecar: the envelope is unchanged, the
    # definition it loads now comes from a file outside the repository.
    if not _can_symlink(tmp_path):
        pytest.skip("this system cannot create symbolic links")
    folder = "detections/sentinel_playbook"
    repo = tmp_path / "pr"
    repo.mkdir()
    _repo(repo, {
        f"{folder}/pb-one.yml": (
            "id: pb-one\nversion: 1.0.0\nasset: sentinel_playbook\nstatus: production\n"
            "payload:\n  definitionFile: pb-one.workflow.json\n"
        ),
        f"{folder}/pb-one.workflow.json": '{"actions": {"a": "v1"}}',
    })
    outside = tmp_path / "tool" / "other.workflow.json"
    outside.parent.mkdir()
    outside.write_bytes(b'{"actions": {"a": "v2"}}')
    sidecar = repo / folder / "pb-one.workflow.json"
    sidecar.unlink()
    sidecar.symlink_to(Path("..", "..", "..", "tool", "other.workflow.json"))
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "link the sidecar")
    monkeypatch.chdir(repo)
    assert cvb.main("main") == 1
    assert "symbolic link" in capsys.readouterr().err
    result = _bump("--json")
    assert result.exit_code == 1, result.output
    assert [item["path"] for item in json.loads(result.output)["linked"]] == [f"{folder}/pb-one.yml"]
    assert _version(repo / folder / "pb-one.yml") == "1.0.0"


# ---------------------------------------------------------------------------
# The bot's own entry point (scripts/version_bump_bot.py)
# ---------------------------------------------------------------------------

def _load_bot():
    import importlib.util
    spec = importlib.util.spec_from_file_location("version_bump_bot", SCRIPTS_DIR / "version_bump_bot.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def test_the_bot_writes_its_report_and_outputs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _repo(tmp_path, {_RULE_PATH: _RULE})
    _edit_query(tmp_path / _RULE_PATH)
    report, outputs = tmp_path.parent / "bot-report.json", tmp_path.parent / "bot-outputs.txt"
    monkeypatch.chdir(tmp_path)
    assert _load_bot().main(["--since", "main", "--report", str(report), "--github-output", str(outputs)]) == 0
    assert json.loads(report.read_text(encoding="utf-8"))["bumped"][0]["to"] == "1.0.1"
    assert outputs.read_text(encoding="utf-8").splitlines() == [
        "bumped=1", "by_hand=0", "update_branch=0", "linked=0",
    ]


def test_the_bot_never_loads_a_dotenv_from_the_pull_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The CLI loads .env from the working folder; a pull request could ship
    # one with git settings that run its own code. The bot must not read it.
    _repo(tmp_path, {_RULE_PATH: _RULE})
    (tmp_path / ".env").write_text("CONTENTOPS_DOTENV_PROBE=loaded\n", encoding="utf-8")
    _edit_query(tmp_path / _RULE_PATH)
    monkeypatch.delenv("CONTENTOPS_DOTENV_PROBE", raising=False)
    monkeypatch.chdir(tmp_path)
    out = tmp_path.parent / "o.txt"
    _load_bot().main(["--since", "main", "--report", str(tmp_path.parent / "r.json"), "--github-output", str(out)])
    import os
    assert os.environ.get("CONTENTOPS_DOTENV_PROBE") is None


def test_a_file_with_two_version_keys_is_left_for_a_human(tmp_path: Path) -> None:
    # YAML keeps the last `version:`, the text bump changes the first: the
    # effective version would stay the same and the bot would bump forever.
    _repo(tmp_path, {_RULE_PATH: _RULE + "version: 1.0.0\n"})
    rule = tmp_path / _RULE_PATH
    _edit_query(rule)
    before = rule.read_bytes()
    result = _bump("--json")
    assert result.exit_code == 1, result.output
    report = json.loads(result.output)
    assert report["bumped"] == []
    assert [b["path"] for b in report["by_hand"]] == [_RULE_PATH]
    assert rule.read_bytes() == before


# ---------------------------------------------------------------------------
# Log safety: a file name or rule id from the pull request is data
# ---------------------------------------------------------------------------

_EVIL = "x\n::warning::injected"


def _evil_report():
    from contentops.version_bump import BehindTarget, BumpReport, BumpResult, NeededBump
    return BumpReport(
        target="main",
        bumped=[BumpResult(f"detections/a{_EVIL}.yml", f"id{_EVIL}", "1.0.0", "1.0.1")],
        by_hand=[BumpResult(f"detections/b{_EVIL}.yml", f"id{_EVIL}", f"1.0{_EVIL}", None)],
        update_branch=[BehindTarget(f"detections/c{_EVIL}.yml", f"id{_EVIL}", "1.0.0", f"1.0.1{_EVIL}")],
        linked=[NeededBump(f"detections/d{_EVIL}.yml", "d.yml", "", f"loads {_EVIL}", f"id{_EVIL}", linked=True)],
    )


def test_the_bot_prints_no_workflow_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    # The bot's run holds a write token: a file named "x\n::warning::..."
    # must not become a workflow command in its log.
    bot = _load_bot()
    monkeypatch.setattr(bot, "run_bump", lambda since: _evil_report())
    out = tmp_path.parent / "evil-outputs.txt"
    assert bot.main(["--since", "main", "--report", str(tmp_path.parent / "evil.json"),
                     "--github-output", str(out)]) == 0
    printed = capsys.readouterr()
    assert "::" not in printed.out + printed.err
    assert "injected" in printed.out  # still shown, as text


def test_the_ci_check_prints_no_workflow_command(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    from contentops.version_bump import NeededBump
    monkeypatch.setattr(cvb, "find_needed_bumps", lambda base, committed: [
        NeededBump(f"detections/a{_EVIL}.yml", "a.yml", "1.0.0", f"version unchanged{_EVIL}", "a"),
    ])
    assert cvb.main("main") == 1
    err = capsys.readouterr().err
    assert "::" not in err
    assert "injected" in err


def test_the_cli_prints_no_workflow_command(monkeypatch: pytest.MonkeyPatch) -> None:
    import contentops.version_bump as engine
    monkeypatch.setattr(engine, "run_bump", lambda ref, check=False: _evil_report())
    result = _bump()
    assert "::" not in result.output
    assert "injected" in result.output


def test_the_cli_json_prints_no_workflow_command(monkeypatch: pytest.MonkeyPatch) -> None:
    # The runner reads a legacy "##[warning]" anywhere in a line, also inside
    # a JSON string; JSON's own escaping does not stop it. The markers are
    # written as JSON unicode escapes, so the decoded report is unchanged.
    import contentops.version_bump as engine
    from contentops.version_bump import BumpReport, BumpResult
    report = BumpReport(
        target="main",
        bumped=[BumpResult("detections/a##[warning]x.yml", "id::y", "1.0.0", "1.0.1")],
        by_hand=[], update_branch=[],
    )
    monkeypatch.setattr(engine, "run_bump", lambda ref, check=False: report)
    result = _bump("--json")
    assert "##[" not in result.output
    assert "::" not in result.output
    assert json.loads(result.output) == report.to_json()
