# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0

"""Lint scope: what a pull request is linted on.

A person's PR that changes only detections is linted on the detections
it changes. Every other run -- the pipeline's own PRs (imports), PRs
that touch anything outside the detections path, runs without a base
ref -- lints everything, as before. A first import (a base with no
detection files yet) reports instead of failing. The v2 conftest changes
into ``tmp_path`` for every test.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from contentops.cli import cli
from contentops.lint.scope import CROSS_FILE_RULES, decide_scope
from contentops.lint.summary import FIX_HINTS

_GOOD = "SecurityEvent\n| where TimeGenerated > ago(1h)\n"
_BROKEN = "SecurityEvent\n| where (EventID == 4625\n"  # KQL001, error


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _analytic(rule_id: str, query: str = _GOOD, description: str | None = "Detects things.") -> dict:
    payload = {
        "kind": "Scheduled", "displayName": rule_id, "severity": "Low", "query": query,
        "queryFrequency": "PT1H", "queryPeriod": "PT1H",
        "triggerOperator": "GreaterThan", "triggerThreshold": 0,
    }
    if description is not None:
        payload["description"] = description
    return {"id": rule_id, "version": "1.0.0", "asset": "sentinel_analytic",
            "status": "production", "payload": payload}


def _write(root: Path, doc: dict) -> Path:
    folder = root / "detections" / doc["asset"]
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{doc['id']}.yml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


def _git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args], check=True, capture_output=True, text=True,
    ).stdout


def _repo(root: Path) -> None:
    _git(root, "init", "-q", "-b", "main")
    _git(root, "config", "user.email", "t@example.com")
    _git(root, "config", "user.name", "t")
    _git(root, "config", "commit.gpgsign", "false")
    _commit(root, "base")


def _commit(root: Path, message: str) -> None:
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "--allow-empty", "-m", message)


def _touch(path: Path) -> None:
    """Change a detection file without changing what it means."""
    path.write_text(path.read_text(encoding="utf-8") + "# edited\n", encoding="utf-8")


def _lint(*args: str, env: dict | None = None):
    base = {"GITHUB_HEAD_REF": "", "GITHUB_ACTIONS": "", "GITHUB_STEP_SUMMARY": "",
            "GITHUB_BASE_REF": ""}
    base.update(env or {})
    return CliRunner().invoke(cli, ["lint", "--path", "detections", *args], env=base)


def _shown(output: str) -> dict[str, list[str]]:
    """File name -> rule ids printed under that file's header."""
    out: dict[str, list[str]] = {}
    current = None
    for line in output.splitlines():
        if line.endswith((".yml", ".yaml", ".json")) and not line.startswith(" "):
            current = Path(line.strip()).name
            out.setdefault(current, [])
        elif line.startswith("  ") and current:
            out[current].append(line.split()[0])
    return out


def _rules_file(root: Path, body: str) -> None:
    path = root / "config" / "lint_custom.yml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")


_DESC_RULE = """\
schema_version: 1
rules:
  - id: CUSTOM-DESC
    kinds: [sentinel_analytic]
    any_of: [payload.description]
    severity: error
    scope: {scope}
"""


# ---------------------------------------------------------------------------
# decide_scope
# ---------------------------------------------------------------------------

def _p(tmp_path: Path, rel: str) -> Path:
    return (tmp_path / rel).resolve()


def test_no_diff_is_full(tmp_path: Path) -> None:
    scope = decide_scope(None, tmp_path / "detections", None, ())
    assert scope.kind == "full"
    assert "--changed-since" in scope.reason


def test_bot_branch_is_full(tmp_path: Path) -> None:
    changed = frozenset({_p(tmp_path, "detections/sentinel_analytic/a.yml")})
    scope = decide_scope(changed, tmp_path / "detections", "collect/123", ("collect/",))
    assert scope.kind == "full" and scope.bot_branch
    assert "collect/123" in scope.reason


@pytest.mark.parametrize("other", ["contentops/lint/kql.py", "config/lint_custom.yml", "overrides/x/y.yml"])
def test_a_change_outside_detections_is_full(tmp_path: Path, other: str) -> None:
    changed = frozenset({_p(tmp_path, "detections/sentinel_analytic/a.yml"), _p(tmp_path, other)})
    scope = decide_scope(changed, tmp_path / "detections", "feature/x", ("collect/",))
    assert scope.kind == "full"
    assert other.split("/")[-1] in scope.reason


def test_detections_only_is_changed_including_deleted_files(tmp_path: Path) -> None:
    changed = frozenset({
        _p(tmp_path, "detections/sentinel_analytic/a.yml"),
        _p(tmp_path, "detections/sentinel_playbook/gone.yml"),  # deleted: does not exist
    })
    scope = decide_scope(changed, tmp_path / "detections", "feature/x", ("collect/",))
    assert scope.kind == "changed" and not scope.bot_branch
    assert scope.changed == changed


def test_untracked_files_outside_detections_do_not_widen_the_scope(tmp_path: Path) -> None:
    scratch = _p(tmp_path, "notes.txt")
    new_rule = _p(tmp_path, "detections/sentinel_analytic/new.yml")
    changed = frozenset({scratch, new_rule})
    scope = decide_scope(
        changed, tmp_path / "detections", "feature/x", (), untracked=frozenset({scratch, new_rule}),
    )
    assert scope.kind == "changed"


def test_cli_local_scratch_file_does_not_widen_the_scope(tmp_path: Path) -> None:
    _write(tmp_path, _analytic("old-broken", _BROKEN))
    edited = _write(tmp_path, _analytic("edited-rule"))
    _repo(tmp_path)
    _touch(edited)
    (tmp_path / "scratch.txt").write_text("local notes", encoding="utf-8")
    result = _lint("--changed-since", "HEAD")
    assert result.exit_code == 0, result.output
    assert "changed detections" in result.output


def test_cross_file_rules() -> None:
    assert CROSS_FILE_RULES == frozenset({"PAYLOAD007", "PAYLOAD009"})


# ---------------------------------------------------------------------------
# CLI: changed scope
# ---------------------------------------------------------------------------

def test_detections_only_pr_hides_and_does_not_gate_unchanged_files(tmp_path: Path) -> None:
    _write(tmp_path, _analytic("old-broken", _BROKEN))
    edited = _write(tmp_path, _analytic("edited-rule"))
    _repo(tmp_path)
    _touch(edited)
    result = _lint("--changed-since", "HEAD")
    shown = _shown(result.output)
    assert result.exit_code == 0, result.output
    assert "edited-rule.yml" in shown and "old-broken.yml" not in shown
    assert "Not shown:" in result.output and "1 error" in result.output
    assert "changed detections" in result.output


def test_detections_only_pr_fails_on_an_error_in_a_changed_file(tmp_path: Path) -> None:
    broken = _write(tmp_path, _analytic("old-broken", _BROKEN))
    _write(tmp_path, _analytic("other-rule"))
    _repo(tmp_path)
    _touch(broken)
    result = _lint("--changed-since", "HEAD")
    assert result.exit_code == 1, result.output
    assert "KQL001" in _shown(result.output)["old-broken.yml"]


def _automation(order: int, playbook: str) -> dict:
    return {
        "id": f"auto-{order}", "version": "1.0.0", "asset": "sentinel_automation_rule",
        "status": "production",
        "payload": {
            "displayName": f"rule {order}", "order": order,
            "triggeringLogic": {
                "isEnabled": True, "triggersOn": "Incidents", "triggersWhen": "Created",
                "conditions": [{"conditionType": "Property", "conditionProperties": {
                    "propertyName": "IncidentSeverity", "operator": "Equals",
                    "propertyValues": ["Low"]}}],
            },
            "actions": [{"order": 1, "actionType": "RunPlaybook",
                         "actionConfiguration": {"playbook": playbook}}],
        },
    }


def test_cross_file_finding_on_an_unchanged_file_is_shown_and_fails(tmp_path: Path) -> None:
    pb_dir = tmp_path / "detections" / "sentinel_playbook"
    pb_dir.mkdir(parents=True)
    (pb_dir / "pb.workflow.json").write_text(
        json.dumps({"triggers": {"t": {"type": "Request"}}, "actions": {}}), encoding="utf-8",
    )
    playbook = _write(tmp_path, {
        "id": "pb", "version": "1.0.0", "asset": "sentinel_playbook", "status": "production",
        "payload": {"definitionFile": "pb.workflow.json", "connections": []},
    })
    _write(tmp_path, _automation(1, "pb"))
    _repo(tmp_path)
    playbook.unlink()
    (pb_dir / "pb.workflow.json").unlink()
    result = _lint("--changed-since", "HEAD")
    assert result.exit_code == 1, result.output
    assert "PAYLOAD007" in _shown(result.output)["auto-1.yml"]


# ---------------------------------------------------------------------------
# CLI: full scope
# ---------------------------------------------------------------------------

def test_a_pr_touching_config_gets_the_full_lint_as_today(tmp_path: Path) -> None:
    _write(tmp_path, _analytic("old-broken", _BROKEN))
    edited = _write(tmp_path, _analytic("edited-rule"))
    _repo(tmp_path)
    _touch(edited)
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "notes.txt").write_text("x", encoding="utf-8")
    _git(tmp_path, "add", "config/notes.txt")  # part of the pull request
    result = _lint("--changed-since", "HEAD")
    assert result.exit_code == 1, result.output
    assert "old-broken.yml" in _shown(result.output)
    assert "Not shown:" not in result.output
    assert "notes.txt" in result.output  # the reason names the file


def test_an_import_pr_gets_the_full_lint_and_custom_findings_only_inform(tmp_path: Path) -> None:
    _write(tmp_path, _analytic("old-broken", _BROKEN))
    edited = _write(tmp_path, _analytic("no-desc", description=None))
    _rules_file(tmp_path, _DESC_RULE.format(scope="changed"))
    _repo(tmp_path)
    _touch(edited)
    result = _lint("--changed-since", "HEAD", "--pr-branch", "collect/42")
    shown = _shown(result.output)
    # Built-in errors still fail an import PR (user decision).
    assert result.exit_code == 1, result.output
    assert "old-broken.yml" in shown
    custom = [l for l in result.output.splitlines() if "CUSTOM-DESC" in l]
    assert custom and all(" info " in l and "not enforced here" in l for l in custom), custom


def test_without_changed_since_everything_is_linted_as_today(tmp_path: Path) -> None:
    _write(tmp_path, _analytic("old-broken", _BROKEN))
    result = _lint()
    assert result.exit_code == 1
    assert "old-broken.yml" in _shown(result.output)
    assert "Not shown:" not in result.output


def test_an_unusable_ref_falls_back_to_the_full_lint(tmp_path: Path) -> None:
    _write(tmp_path, _analytic("old-broken", _BROKEN))
    _repo(tmp_path)
    result = _lint("--changed-since", "no-such-ref")
    assert result.exit_code == 1, result.output
    assert "old-broken.yml" in _shown(result.output)
    assert "no-such-ref" in result.output  # the note


# ---------------------------------------------------------------------------
# First import
# ---------------------------------------------------------------------------

def test_first_import_reports_built_in_errors_without_failing(tmp_path: Path) -> None:
    (tmp_path / "detections" / "samples").mkdir(parents=True)
    (tmp_path / "detections" / "samples" / "sentinel.yml").write_text("id: sample\n", encoding="utf-8")
    (tmp_path / "detections" / "README.md").write_text("# readme\n", encoding="utf-8")
    _repo(tmp_path)
    _write(tmp_path, _analytic("imported-broken", _BROKEN))
    _write(tmp_path, _analytic("imported-fine"))
    summary = tmp_path / "summary.md"
    result = _lint("--changed-since", "HEAD", "--pr-branch", "collect/1", "--summary-file", str(summary))
    assert result.exit_code == 0, result.output
    assert "KQL001" in _shown(result.output)["imported-broken.yml"]
    assert "first import" in result.output.lower()
    assert "first import" in summary.read_text(encoding="utf-8").lower()


def test_first_import_still_fails_on_a_file_that_does_not_load(tmp_path: Path) -> None:
    (tmp_path / "detections").mkdir()
    _repo(tmp_path)
    folder = tmp_path / "detections" / "sentinel_analytic"
    folder.mkdir()
    (folder / "broken.yml").write_text("id: [unclosed\n", encoding="utf-8")
    result = _lint("--changed-since", "HEAD", "--pr-branch", "collect/1")
    assert result.exit_code == 1, result.output
    assert "ENVELOPE001" in result.output


def test_a_later_import_fails_on_built_in_errors_as_usual(tmp_path: Path) -> None:
    _write(tmp_path, _analytic("existing-rule"))
    _repo(tmp_path)
    _write(tmp_path, _analytic("imported-broken", _BROKEN))
    result = _lint("--changed-since", "HEAD", "--pr-branch", "collect/2")
    assert result.exit_code == 1, result.output
    assert "first import" not in result.output.lower()


# ---------------------------------------------------------------------------
# Run summary
# ---------------------------------------------------------------------------

def test_summary_file_for_a_changed_scope_run(tmp_path: Path) -> None:
    _write(tmp_path, _analytic("old-broken", _BROKEN))
    edited = _write(tmp_path, _analytic("edited-broken", _BROKEN))
    _repo(tmp_path)
    _touch(edited)
    summary = tmp_path / "summary.md"
    result = _lint("--changed-since", "HEAD", "--summary-file", str(summary))
    text = summary.read_text(encoding="utf-8")
    assert result.exit_code == 1
    assert "**Scope:**" in text and "changed detections" in text
    assert "| Rule | Severity | Files | Findings | Fails the run |" in text
    assert any(l.startswith("| KQL001 | error | 1 |") and l.rstrip().endswith("| yes |") for l in text.splitlines()), text
    assert "Not shown:" in text
    assert "edited-broken.yml" in text and "old-broken.yml" not in text
    assert FIX_HINTS["KQL001"] in text


def test_summary_start_here_is_capped_and_hints_only_present_rules(tmp_path: Path) -> None:
    for i in range(12):
        _write(tmp_path, _analytic(f"broken-{i:02d}", _BROKEN))
    summary = tmp_path / "summary.md"
    _lint("--summary-file", str(summary))
    text = summary.read_text(encoding="utf-8")
    listed = [l for l in text.splitlines() if l.startswith("- `") and "broken-" in l]
    assert len(listed) == 10, text
    assert "and 2 more" in text
    assert FIX_HINTS["KQL001"] in text
    assert FIX_HINTS["KQL007"] not in text


def test_summary_env_var_is_used_and_nothing_is_written_without_it(tmp_path: Path) -> None:
    _write(tmp_path, _analytic("rule-a"))
    target = tmp_path / "step-summary.md"
    _lint(env={"GITHUB_STEP_SUMMARY": str(target)})
    assert target.read_text(encoding="utf-8").count("**Scope:**") == 1
    _lint()
    assert target.read_text(encoding="utf-8").count("**Scope:**") == 1  # not appended again


def test_every_built_in_rule_has_a_fix_hint() -> None:
    from contentops.catalog.inspect import _RULE_REGISTRY
    missing = sorted(rid for rid, _sev, _mod in _RULE_REGISTRY if not FIX_HINTS.get(rid))
    assert missing == []


# ---------------------------------------------------------------------------
# --changed (local shortcut)
# ---------------------------------------------------------------------------

def _with_origin(tmp_path: Path, origin: Path) -> None:
    _git(origin, "init", "-q", "--bare", "-b", "main")
    _git(tmp_path, "remote", "add", "origin", str(origin))
    _git(tmp_path, "push", "-q", "origin", "main")
    _git(tmp_path, "fetch", "-q", "origin")


def test_changed_uses_the_merge_base_so_a_branch_behind_main_does_not_over_report(
    tmp_path: Path, tmp_path_factory,
) -> None:
    mine = _write(tmp_path, _analytic("my-rule", description=None))
    theirs = _write(tmp_path, _analytic("their-rule", description=None))
    _rules_file(tmp_path, _DESC_RULE.format(scope="changed"))
    _repo(tmp_path)
    _with_origin(tmp_path, tmp_path_factory.mktemp("origin"))
    _git(tmp_path, "checkout", "-q", "-b", "feature")
    _touch(mine)
    _commit(tmp_path, "mine")
    # main moves on after the branch was made
    _git(tmp_path, "checkout", "-q", "main")
    _touch(theirs)
    _commit(tmp_path, "theirs")
    _git(tmp_path, "push", "-q", "origin", "main")
    _git(tmp_path, "checkout", "-q", "feature")
    _git(tmp_path, "fetch", "-q", "origin")

    result = _lint("--changed")
    custom = {name for name, ids in _shown(result.output).items() if "CUSTOM-DESC" in ids}
    assert custom == {"my-rule.yml"}, result.output


def test_changed_honours_github_base_ref(tmp_path: Path, tmp_path_factory) -> None:
    mine = _write(tmp_path, _analytic("my-rule", description=None))
    _rules_file(tmp_path, _DESC_RULE.format(scope="changed"))
    _repo(tmp_path)
    _with_origin(tmp_path, tmp_path_factory.mktemp("origin"))
    _git(tmp_path, "push", "-q", "origin", "main:release")
    _git(tmp_path, "fetch", "-q", "origin")
    _touch(mine)
    result = _lint("--changed", env={"GITHUB_BASE_REF": "release"})
    assert "my-rule.yml" in _shown(result.output), result.output
    assert "origin/release" in result.output


def test_changed_and_changed_since_together_is_a_usage_error(tmp_path: Path) -> None:
    _write(tmp_path, _analytic("rule-a"))
    result = _lint("--changed", "--changed-since", "HEAD")
    assert result.exit_code == 2


def test_changed_without_a_base_names_git_fetch(tmp_path: Path) -> None:
    _write(tmp_path, _analytic("rule-a"))
    _repo(tmp_path)
    result = _lint("--changed")
    assert result.exit_code != 0
    assert "git fetch" in result.output


# ---------------------------------------------------------------------------
# Review follow-ups: sidecars, bot branches without a diff, nested
# folders, the custom report
# ---------------------------------------------------------------------------

def _playbook(root: Path, sidecar: str) -> Path:
    pb_dir = root / "detections" / "sentinel_playbook"
    pb_dir.mkdir(parents=True, exist_ok=True)
    (pb_dir / sidecar).write_text(
        json.dumps({"triggers": {"t": {"type": "Request"}}, "actions": {}}), encoding="utf-8",
    )
    return _write(root, {
        "id": "pb", "version": "1.0.0", "asset": "sentinel_playbook", "status": "production",
        "payload": {"definitionFile": sidecar, "connections": []},
    })


@pytest.mark.parametrize("sidecar", ["pb.workflow.json", "shared.workflow.json"])
def test_a_broken_sidecar_fails_its_playbook(tmp_path: Path, sidecar: str) -> None:
    # The sidecar is named in `definitionFile`, not only `<stem>.*`.
    _playbook(tmp_path, sidecar)
    _repo(tmp_path)
    (tmp_path / "detections" / "sentinel_playbook" / sidecar).write_text("{not json", encoding="utf-8")
    result = _lint("--changed-since", "HEAD")
    assert result.exit_code == 1, result.output
    assert "ENVELOPE001" in _shown(result.output)["pb.yml"]
    assert "Not shown:" not in result.output


def test_an_edited_sidecar_shows_the_findings_it_enforces(tmp_path: Path) -> None:
    _playbook(tmp_path, "shared.workflow.json")
    _rules_file(tmp_path, """\
schema_version: 1
rules:
  - id: CUSTOM-PB-DESC
    kinds: [sentinel_playbook]
    any_of: [metadata.description]
    severity: error
""")
    _repo(tmp_path)
    sidecar = tmp_path / "detections" / "sentinel_playbook" / "shared.workflow.json"
    sidecar.write_text(
        json.dumps({"triggers": {"t": {"type": "Request"}}, "actions": {}, "outputs": {}}),
        encoding="utf-8",
    )
    result = _lint("--changed-since", "HEAD")
    # Enforced because the playbook changed, so it must also be shown.
    assert result.exit_code == 1, result.output
    assert "CUSTOM-PB-DESC" in _shown(result.output)["pb.yml"]


@pytest.mark.parametrize("extra", [[], ["--changed-since", "no-such-ref"]])
def test_a_bot_branch_without_a_diff_keeps_custom_rules_informational(
    tmp_path: Path, extra: list[str],
) -> None:
    _write(tmp_path, _analytic("no-desc", description=None))
    _rules_file(tmp_path, _DESC_RULE.format(scope="all"))
    _repo(tmp_path)
    result = _lint(*extra, "--pr-branch", "collect/42")
    assert result.exit_code == 0, result.output
    custom = [l for l in result.output.splitlines() if "CUSTOM-DESC" in l]
    assert custom and all(" info " in l and "not enforced here" in l for l in custom), custom
    assert "collect/42" in result.output  # the scope line names the reason


def test_decide_scope_keeps_the_bot_branch_without_a_diff(tmp_path: Path) -> None:
    scope = decide_scope(None, tmp_path / "detections", "collect/42", ["collect/"])
    assert scope.kind == "full"
    assert scope.bot_branch


def test_a_failed_comparison_is_named_as_the_scope_reason(tmp_path: Path) -> None:
    _write(tmp_path, _analytic("rule-a"))
    _repo(tmp_path)
    result = _lint("--changed-since", "no-such-ref")
    scope_line = next(l for l in result.output.splitlines() if l.startswith("Scope:"))
    assert "could not compare with no-such-ref" in scope_line, scope_line


def test_a_base_with_nested_detections_is_not_a_first_import(tmp_path: Path) -> None:
    flat = _write(tmp_path, _analytic("rule"))
    nested = flat.parent / "team" / flat.name
    nested.parent.mkdir()
    flat.rename(nested)
    _repo(tmp_path)
    nested.write_text(
        nested.read_text(encoding="utf-8").replace("ago(1h)", "ago(1h"), encoding="utf-8",
    )
    result = _lint("--changed-since", "HEAD")
    assert result.exit_code == 1, result.output
    assert "First import" not in result.output


def test_custom_report_shows_gaps_on_unchanged_files(tmp_path: Path) -> None:
    _write(tmp_path, _analytic("old-no-desc", description=None))
    edited = _write(tmp_path, _analytic("edited"))
    _rules_file(tmp_path, _DESC_RULE.format(scope="changed"))
    _repo(tmp_path)
    _touch(edited)
    result = _lint("--changed-since", "HEAD", "--custom-report")
    assert result.exit_code == 0, result.output
    assert "CUSTOM-DESC: 1 file(s)" in result.output
    assert "CUSTOM-DESC" in _shown(result.output).get("old-no-desc.yml", []), result.output


def test_lint_of_one_kind_folder_is_not_a_first_import_when_other_kinds_exist(
    tmp_path: Path,
) -> None:
    _write(tmp_path, {**_analytic("existing"), "asset": "sentinel_hunting",
                      "payload": {"displayName": "h", "query": _GOOD}})
    _repo(tmp_path)
    _write(tmp_path, _analytic("new-broken", _BROKEN))
    _git(tmp_path, "add", "-A")
    result = _lint("--changed-since", "HEAD", "--path", "detections/sentinel_analytic")
    assert "First import" not in result.output, result.output
    assert result.exit_code == 1, result.output


def _gating_count(output: str) -> int:
    lines = [l for l in output.splitlines() if "at-or-above severity" in l]
    return int(lines[0].split()[0]) if lines else 0


def test_findings_marked_not_enforced_never_fail_the_run(tmp_path: Path) -> None:
    # --severity info gates every info finding, but not one the rule
    # itself marks "(not enforced here)".
    _write(tmp_path, _analytic("no-desc", description=None))
    _repo(tmp_path)
    without = _gating_count(_lint("--severity", "info").output)
    _rules_file(tmp_path, _DESC_RULE.format(scope="changed"))
    result = _lint("--severity", "info")
    assert "not enforced here" in result.output, result.output
    assert _gating_count(result.output) == without, result.output


def test_a_rule_message_cannot_start_a_workflow_command(tmp_path: Path) -> None:
    _write(tmp_path, _analytic("no-desc", description=None))
    _rules_file(tmp_path, """\
schema_version: 1
rules:
  - id: CUSTOM-DESC
    kinds: [sentinel_analytic]
    any_of: [payload.description]
    severity: error
    scope: all
    message: |
      first line
      ::error file=x.yml::injected
""")
    summary = tmp_path / "summary.md"
    result = _lint("--annotations", "off", "--summary-file", str(summary))
    assert not any(l.startswith("::") for l in result.output.splitlines()), result.output
    assert not any(l.startswith("::") for l in summary.read_text(encoding="utf-8").splitlines())


def test_the_summary_table_escapes_pipes(tmp_path: Path) -> None:
    # Custom rule ids cannot hold a pipe any more; the table still
    # escapes one, whatever produces the rule id.
    from contentops.lint.kql import LintFinding
    from contentops.lint.summary import ShownFinding, render_summary
    text = render_summary(
        scope_line="x", shown=[ShownFinding(tmp_path / "r.yml", LintFinding("KQL|X", "error", "m"), True)],
        hidden=None, custom_messages={}, repo_root=tmp_path,
    )
    rows = [l for l in text.splitlines() if "KQL" in l and l.startswith("|")]
    assert rows and all(l.replace("\\|", "").count("|") == 6 for l in rows), rows


@pytest.mark.parametrize("marker", ["::error file=x.yml::injected", "##[error]injected"])
def test_finding_text_cannot_hold_a_workflow_command(tmp_path: Path, marker: str) -> None:
    _write(tmp_path, _analytic("no-desc", description=None))
    _rules_file(tmp_path, _DESC_RULE.format(scope="all") + f"    message: 'first line {marker}'\n")
    summary = tmp_path / "summary.md"
    result = _lint("--annotations", "off", "--summary-file", str(summary))
    assert "CUSTOM-DESC" in result.output, result.output
    for text in (result.output, summary.read_text(encoding="utf-8")):
        assert "::error" not in text and "##[" not in text, text


def test_a_kind_folder_from_inside_detections_is_not_a_first_import(
    tmp_path: Path, monkeypatch,
) -> None:
    _write(tmp_path, _analytic("existing"))
    _repo(tmp_path)
    _write(tmp_path, _analytic("new-broken", _BROKEN))
    _git(tmp_path, "add", "-A")
    monkeypatch.chdir(tmp_path / "detections")
    result = CliRunner().invoke(
        cli, ["lint", "--path", "sentinel_analytic", "--changed-since", "HEAD"],
        env={"GITHUB_HEAD_REF": "", "GITHUB_ACTIONS": "", "GITHUB_STEP_SUMMARY": "",
             "GITHUB_BASE_REF": ""},
    )
    assert "First import" not in result.output, result.output
    assert result.exit_code == 1, result.output


def test_a_team_folder_inside_a_kind_is_not_a_first_import(tmp_path: Path) -> None:
    flat = _write(tmp_path, _analytic("existing"))
    team = flat.parent / "team"
    team.mkdir()
    flat.rename(team / flat.name)
    _repo(tmp_path)
    broken = _write(tmp_path, _analytic("new-broken", _BROKEN))
    broken.rename(team / broken.name)
    _git(tmp_path, "add", "-A")
    result = _lint("--changed-since", "HEAD", "--path", "detections/sentinel_analytic/team")
    assert "First import" not in result.output, result.output
    assert result.exit_code == 1, result.output


def test_a_kind_that_is_not_text_does_not_stop_lint(tmp_path: Path) -> None:
    doc = _analytic("odd-kind")
    doc["payload"]["kind"] = []
    del doc["payload"]["query"]
    _write(tmp_path, doc)
    _write(tmp_path, _analytic("other"))
    result = _lint()
    assert result.exception is None or isinstance(result.exception, SystemExit), repr(result.exception)
    assert "Lint summary:" in result.output, result.output


def test_a_playbook_rule_can_require_definition_file(tmp_path: Path) -> None:
    _playbook(tmp_path, "pb.workflow.json")
    _rules_file(tmp_path, """\
schema_version: 1
rules:
  - id: CUSTOM-PB-FILE
    kinds: [sentinel_playbook]
    any_of: [payload.definitionFile]
    severity: error
    scope: all
""")
    result = _lint()
    assert "CUSTOM-PB-FILE" not in result.output, result.output


def test_a_stem_named_file_does_not_mark_a_playbook_with_an_explicit_sidecar(tmp_path: Path) -> None:
    # pb.yml loads shared.workflow.json; pb.workflow.json next to it is
    # not its sidecar, so changing it does not change pb.yml.
    _playbook(tmp_path, "shared.workflow.json")
    stray = tmp_path / "detections" / "sentinel_playbook" / "pb.workflow.json"
    stray.write_text("{}", encoding="utf-8")
    _rules_file(tmp_path, """\
schema_version: 1
rules:
  - id: CUSTOM-PB-DESC
    kinds: [sentinel_playbook]
    any_of: [metadata.description]
    severity: error
""")
    _repo(tmp_path)
    stray.write_text('{"changed": true}', encoding="utf-8")
    result = _lint("--changed-since", "HEAD")
    assert result.exit_code == 0, result.output
    assert "pb.yml" not in _shown(result.output), result.output


def test_unknown_sidecars_still_use_the_name_fallback(tmp_path: Path) -> None:
    from contentops.lint.scope import LintScope
    folder = (tmp_path / "detections" / "sentinel_playbook").resolve()
    scope = LintScope("changed", "x", frozenset({folder / "pb.workflow.json"}))
    assert scope.file_changed(folder / "pb.yml")            # sidecars unknown
    assert not scope.file_changed(folder / "pb.yml", ())    # known: none
    assert scope.file_changed(folder / "pb.yml", (folder / "pb.workflow.json",))


def test_the_run_summary_is_written_when_a_name_is_not_utf8(tmp_path: Path, monkeypatch) -> None:
    # On Linux a file name that is not UTF-8 reaches the summary with
    # surrogate escapes; writing it must not stop lint.
    _write(tmp_path, _analytic("rule"))
    monkeypatch.setattr(
        "contentops.cli.commands.lint.render_summary", lambda **_: "| rule-\udce9.yml |\n",
    )
    summary = tmp_path / "summary.md"
    result = _lint("--summary-file", str(summary))
    assert result.exception is None or isinstance(result.exception, SystemExit), repr(result.exception)
    assert "rule-\\udce9.yml" in summary.read_text(encoding="utf-8")


def test_log_text_keeps_undecodable_bytes_visible() -> None:
    from contentops.lint.summary import safe_text
    assert safe_text("detections/rule-\udce9.yml") == "detections/rule-\\udce9.yml"
