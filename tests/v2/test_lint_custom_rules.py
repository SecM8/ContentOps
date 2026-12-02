# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0

"""Tests for user-defined lint rules (``config/lint_custom.yml``).

The v2 conftest changes into ``tmp_path`` for every test, so the
default config path and ``changed_paths()`` both resolve inside the
test's own directory.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from contentops.cli import cli
from contentops.core.asset import Asset
from contentops.lint.custom_rules import (
    DEFAULT_SKIP_BRANCHES,
    CustomRule,
    branch_is_skipped,
    is_filled,
    load_custom_rules,
)
from contentops.lint.runner import lint_assets


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

_QUERY = "DeviceProcessEvents\n| where Timestamp > ago(1h)\n"


def _defender(rule_id: str, *, description=None, alert_description=None, extra_alert=None) -> dict:
    alert = {"title": rule_id, "severity": "medium"}
    if alert_description is not None:
        alert["description"] = alert_description
    alert.update(extra_alert or {})
    payload = {
        "displayName": rule_id,
        "queryCondition": {"queryText": _QUERY},
        "schedule": {"frequency": "PT1H"},
        "detectionAction": {"alertTemplate": alert},
    }
    if description is not None:
        payload["description"] = description
    return {
        "id": rule_id, "version": "1.0.0",
        "asset": "defender_custom_detection", "status": "production",
        "payload": payload,
    }


def _sentinel(rule_id: str, *, description=None, metadata=None) -> dict:
    payload = {
        "kind": "Scheduled", "displayName": rule_id, "severity": "Low",
        "query": "SecurityEvent\n| where TimeGenerated > ago(1h)\n",
        "queryFrequency": "PT1H", "queryPeriod": "PT1H",
        "triggerOperator": "GreaterThan", "triggerThreshold": 0,
    }
    if description is not None:
        payload["description"] = description
    doc = {
        "id": rule_id, "version": "1.0.0",
        "asset": "sentinel_analytic", "status": "production",
        "payload": payload,
    }
    if metadata is not None:
        doc["metadata"] = metadata
    return doc


def _write(root: Path, doc: dict) -> Path:
    folder = root / "detections" / doc["asset"]
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{doc['id']}.yml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


def _config(root: Path, body: str) -> Path:
    path = root / "config" / "lint_custom.yml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    return path


_SENTINEL_RULE = """\
schema_version: 1
rules:
  - id: CUSTOM-DESC
    kinds: [sentinel_analytic]
    any_of: [payload.description, metadata.description]
    severity: {severity}
    scope: {scope}
"""


def _sentinel_rule(severity: str = "error", scope: str = "all") -> str:
    return _SENTINEL_RULE.format(severity=severity, scope=scope)


def _lint(*args: str, env: dict | None = None):
    base_env = {"GITHUB_HEAD_REF": ""}
    base_env.update(env or {})
    return CliRunner().invoke(cli, ["lint", "--path", "detections", *args], env=base_env)


def _custom_lines(output: str) -> list[str]:
    return [line for line in output.splitlines() if "CUSTOM-" in line]


def _custom_by_file(output: str) -> dict[str, list[str]]:
    """Map file name -> CUSTOM- finding lines printed under its header."""
    out: dict[str, list[str]] = {}
    current = None
    for line in output.splitlines():
        if line and not line.startswith(" "):
            current = line.strip()
        elif "CUSTOM-" in line and current:
            out.setdefault(Path(current).name, []).append(line.strip())
    return out


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def _git_repo(root: Path) -> None:
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "test@example.com")
    _git(root, "config", "user.name", "test")
    _git(root, "config", "commit.gpgsign", "false")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "base")


def _ids(findings) -> list[str]:
    return [f.rule_id for f in findings]


# ---------------------------------------------------------------------------
# is_filled
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value", [None, "", "   ", "TODO (META002): describe it", "todo", [], {}])
def test_empty_values_are_not_filled(value) -> None:
    assert is_filled(value) is False


@pytest.mark.parametrize("value", ["x", ["a"], {"a": 1}, 0, False, 1.5])
def test_values_are_filled(value) -> None:
    assert is_filled(value) is True


def test_min_length_applies_to_strings_only() -> None:
    assert is_filled("tbd", min_length=20) is False
    assert is_filled("   " + "a" * 20 + "   ", min_length=20) is True
    assert is_filled(["x"], min_length=20) is True


# ---------------------------------------------------------------------------
# branch_is_skipped
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("branch", ["drift/auto-1", "collect/2", "emergency-disable/x-3", "lock/disable-x-4"])
def test_default_bot_branches_are_skipped(branch) -> None:
    assert branch_is_skipped(branch, DEFAULT_SKIP_BRANCHES) is True


@pytest.mark.parametrize("branch", [None, "", "feature/x", "my-drift/x"])
def test_other_branches_are_not_skipped(branch) -> None:
    assert branch_is_skipped(branch, DEFAULT_SKIP_BRANCHES) is False


def test_empty_skip_list_skips_nothing() -> None:
    assert branch_is_skipped("drift/auto-1", ()) is False


# ---------------------------------------------------------------------------
# load_custom_rules
# ---------------------------------------------------------------------------

def test_missing_file_gives_no_rules_and_no_findings(tmp_path: Path) -> None:
    config, findings = load_custom_rules(tmp_path / "nope.yml")
    assert config.rules == ()
    assert findings == []


def test_valid_file_and_defaults(tmp_path: Path) -> None:
    path = _config(tmp_path, """\
schema_version: 1
rules:
  - id: CUSTOM-DESC
    kinds: [defender_custom_detection, sentinel_analytic]
    any_of: [payload.description]
""")
    config, findings = load_custom_rules(path)
    assert findings == []
    assert config.skip_branches == DEFAULT_SKIP_BRANCHES
    (rule,) = config.rules
    assert rule == CustomRule(
        id="CUSTOM-DESC",
        kinds=(Asset.DEFENDER_CUSTOM_DETECTION, Asset.SENTINEL_ANALYTIC),
        any_of=("payload.description",),
        severity="error", scope="changed", min_length=None, message=None,
    )


def test_empty_skip_branches_turns_skipping_off(tmp_path: Path) -> None:
    path = _config(tmp_path, "schema_version: 1\nskip_branches: []\nrules: []\n")
    config, findings = load_custom_rules(path)
    assert findings == []
    assert config.skip_branches == ()


def test_yaml_error_is_custom000_with_line(tmp_path: Path) -> None:
    path = _config(tmp_path, "schema_version: 1\nrules: [\n")
    config, findings = load_custom_rules(path)
    assert config.rules == ()
    assert _ids(findings) == ["CUSTOM000"]
    assert findings[0].severity == "error"
    assert findings[0].line is not None


@pytest.mark.parametrize("body, needle", [
    ("- a list\n", "mapping"),
    ("schema_version: 1\nrules: {}\n", "rules"),
    ("schema_version: 2\nrules: []\n", "schema_version"),
    ("schema_version: 1\nrules: []\nskip_branches: drift/\n", "skip_branches"),
    ("schema_version: 1\nrules: []\nextra: 1\n", "extra"),
])
def test_top_level_problems_are_custom000(tmp_path: Path, body: str, needle: str) -> None:
    _, findings = load_custom_rules(_config(tmp_path, body))
    assert _ids(findings) == ["CUSTOM000"]
    assert needle in findings[0].message


_RULE_OK = {"id": "CUSTOM-OK", "kinds": ["sentinel_analytic"], "any_of": ["payload.description"]}


@pytest.mark.parametrize("change, needle", [
    ({"id": None}, "id"),
    ({"id": "DESC"}, "CUSTOM-"),
    ({"kinds": None}, "kinds"),
    ({"kinds": ["sentinel_alert"]}, "sentinel_alert"),
    ({"any_of": []}, "any_of"),
    ({"any_of": [1]}, "any_of"),
    ({"any_of": ["description"]}, "payload."),
    ({"severity": "fatal"}, "severity"),
    ({"scope": "new"}, "scope"),
    ({"min_length": 0}, "min_length"),
    ({"min_length": "20"}, "min_length"),
    ({"min_length": True}, "min_length"),
    ({"anyof": ["payload.description"]}, "anyof"),
])
def test_rule_problems_are_custom000_and_valid_rules_still_load(tmp_path: Path, change, needle) -> None:
    bad = {**_RULE_OK, "id": "CUSTOM-BAD", **change}
    bad = {k: v for k, v in bad.items() if v is not None}
    doc = {"schema_version": 1, "rules": [bad, _RULE_OK]}
    config, findings = load_custom_rules(_config(tmp_path, yaml.safe_dump(doc)))
    assert _ids(findings) == ["CUSTOM000"], findings
    assert needle in findings[0].message
    assert [r.id for r in config.rules] == ["CUSTOM-OK"]


def test_duplicate_id_is_custom000(tmp_path: Path) -> None:
    doc = {"schema_version": 1, "rules": [_RULE_OK, _RULE_OK]}
    config, findings = load_custom_rules(_config(tmp_path, yaml.safe_dump(doc)))
    assert _ids(findings) == ["CUSTOM000"]
    assert "duplicate" in findings[0].message
    assert [r.id for r in config.rules] == ["CUSTOM-OK"]


# ---------------------------------------------------------------------------
# lint_assets: rule evaluation (scope: all, no git needed)
# ---------------------------------------------------------------------------

def _run(tmp_path: Path, config_body: str, **kwargs):
    from contentops.lint.custom_rules import CustomLintRun
    path = _config(tmp_path, config_body)
    config, findings = load_custom_rules(path)
    run = CustomLintRun(config=config, config_path=path, config_findings=tuple(findings), **kwargs)
    return lint_assets(tmp_path / "detections", custom=run)


def _custom_findings(linted) -> dict[str, list]:
    out: dict[str, list] = {}
    for lf in linted:
        hits = [f for f in lf.findings if f.rule_id.startswith("CUSTOM")]
        if hits:
            out[lf.path.name] = hits
    return out


def test_any_of_passes_when_one_field_is_filled(tmp_path: Path) -> None:
    _write(tmp_path, _sentinel("with-payload-desc", description="Detects brute force."))
    _write(tmp_path, _sentinel("with-meta-desc", metadata={"description": "Detects brute force."}))
    _write(tmp_path, _sentinel("no-desc"))
    _write(tmp_path, _sentinel("todo-desc", description="TODO (META002): write it"))
    found = _custom_findings(_run(tmp_path, _sentinel_rule()))
    assert sorted(found) == ["no-desc.yml", "todo-desc.yml"], found
    (finding,) = found["no-desc.yml"]
    assert finding.rule_id == "CUSTOM-DESC"
    assert finding.severity == "error"
    assert "payload.description" in finding.message and "metadata.description" in finding.message


def test_kind_filter(tmp_path: Path) -> None:
    _write(tmp_path, _defender("defender-no-desc"))
    found = _custom_findings(_run(tmp_path, _sentinel_rule()))
    assert found == {}


def test_nested_defender_path_and_custom_message(tmp_path: Path) -> None:
    _write(tmp_path, _defender("alert-desc-only", alert_description="Alert text here."))
    _write(tmp_path, _defender("nothing"))
    found = _custom_findings(_run(tmp_path, """\
schema_version: 1
rules:
  - id: CUSTOM-DESC-DEFENDER
    kinds: [defender_custom_detection]
    any_of: [payload.description, payload.detectionAction.alertTemplate.description]
    scope: all
    message: Add a description to the rule or its alert.
"""))
    assert list(found) == ["nothing.yml"]
    assert found["nothing.yml"][0].message.startswith("Add a description to the rule or its alert.")


def test_min_length_in_rule(tmp_path: Path) -> None:
    _write(tmp_path, _sentinel("short", description="tbd"))
    _write(tmp_path, _sentinel("long", description="Detects repeated failed logons from one IP."))
    found = _custom_findings(_run(tmp_path, _sentinel_rule() + "    min_length: 20\n"))
    assert list(found) == ["short.yml"]
    assert "20" in found["short.yml"][0].message


@pytest.mark.parametrize("severity", ["error", "warning", "info"])
def test_severity_is_passed_through(tmp_path: Path, severity: str) -> None:
    _write(tmp_path, _sentinel("no-desc"))
    found = _custom_findings(_run(tmp_path, _sentinel_rule(severity=severity)))
    assert [f.severity for f in found["no-desc.yml"]] == [severity]


def test_lint_assets_without_custom_run_applies_no_custom_rules(tmp_path: Path) -> None:
    """``contentops new`` calls lint_assets without a custom run."""
    _write(tmp_path, _sentinel("no-desc"))
    _config(tmp_path, _sentinel_rule())
    assert _custom_findings(lint_assets(tmp_path / "detections")) == {}


# ---------------------------------------------------------------------------
# Path typo check (CUSTOM000)
# ---------------------------------------------------------------------------

def _path_rule(kind: str, path: str) -> str:
    return (
        "schema_version: 1\nrules:\n"
        f"  - id: CUSTOM-P\n    kinds: [{kind}]\n    any_of: [{path}]\n    scope: all\n"
    )


def _config_findings(linted) -> list:
    return [f for lf in linted if lf.path.name == "lint_custom.yml" for f in lf.findings]


def test_typo_path_is_custom000_with_suggestion(tmp_path: Path) -> None:
    _write(tmp_path, _sentinel("rule-x", description="d"))
    findings = _config_findings(_run(tmp_path, _path_rule("sentinel_analytic", "payload.descriptionText")))
    assert _ids(findings) == ["CUSTOM000"]
    assert "payload.descriptionText" in findings[0].message
    assert "Did you mean 'payload.description'?" in findings[0].message


@pytest.mark.parametrize("kind, path", [
    ("defender_custom_detection", "payload.detectionAction.alertTemplate.description"),
    ("defender_custom_detection", "payload.description"),
    ("defender_custom_detection", "metadata.description"),
    ("sentinel_analytic", "payload.alertDetailsOverride.alertDescriptionFormat"),
    # Exists in some Sentinel kinds' models only (Scheduled, not Fusion).
    ("sentinel_analytic", "payload.queryFrequency"),
    # Below a free-form mapping in the model.
    ("defender_custom_detection", "payload.detectionAction.alertTemplate.entityMappings.hosts"),
    # No payload model for hunting queries: payload paths are not checked.
    ("sentinel_hunting", "payload.anything"),
])
def test_known_paths_pass_the_typo_check(tmp_path: Path, kind: str, path: str) -> None:
    _write(tmp_path, _sentinel("rule-x", description="d"))
    assert _config_findings(_run(tmp_path, _path_rule(kind, path))) == []


def test_path_used_in_a_repo_file_passes_even_if_the_model_lacks_it(tmp_path: Path) -> None:
    """The Defender model has no ``alertTemplate.tactics``; real rules do."""
    _write(tmp_path, _defender("rule-x", alert_description="a", extra_alert={"tactics": [{"tactic": "Execution"}]}))
    path = "payload.detectionAction.alertTemplate.tactics"
    assert _config_findings(_run(tmp_path, _path_rule("defender_custom_detection", path))) == []


def test_metadata_typo_is_custom000(tmp_path: Path) -> None:
    _write(tmp_path, _sentinel("rule-x", description="d"))
    findings = _config_findings(_run(tmp_path, _path_rule("sentinel_analytic", "metadata.descriptionText")))
    assert _ids(findings) == ["CUSTOM000"]


# ---------------------------------------------------------------------------
# CLI: gating, changed-only, branch skip, report
# ---------------------------------------------------------------------------

def test_cli_error_rule_fails_and_warning_rule_continues(tmp_path: Path) -> None:
    _write(tmp_path, _sentinel("no-desc"))
    _config(tmp_path, _sentinel_rule(severity="error"))
    result = _lint()
    assert result.exit_code == 1, result.output
    assert any("CUSTOM-DESC" in line and "error" in line for line in _custom_lines(result.output))

    _config(tmp_path, _sentinel_rule(severity="warning"))
    result = _lint()
    assert result.exit_code == 0, result.output
    assert any("CUSTOM-DESC" in line and "warning" in line for line in _custom_lines(result.output))


def test_cli_broken_config_fails(tmp_path: Path) -> None:
    _write(tmp_path, _sentinel("rule-x", description="d"))
    _config(tmp_path, "schema_version: 1\nrules: [\n")
    result = _lint()
    assert result.exit_code == 1, result.output
    assert "CUSTOM000" in result.output


def test_cli_missing_config_changes_nothing(tmp_path: Path) -> None:
    _write(tmp_path, _sentinel("no-desc"))
    result = _lint()
    assert result.exit_code == 0, result.output
    assert "CUSTOM" not in result.output


def test_cli_custom_rules_option_points_at_another_file(tmp_path: Path) -> None:
    _write(tmp_path, _sentinel("no-desc"))
    other = tmp_path / "elsewhere.yml"
    other.write_text(_sentinel_rule(), encoding="utf-8")
    result = _lint("--custom-rules", str(other))
    assert result.exit_code == 1, result.output
    assert _custom_lines(result.output)


def test_cli_changed_only_flags_just_the_changed_file(tmp_path: Path) -> None:
    changed = _write(tmp_path, _sentinel("changed-no-desc"))
    _write(tmp_path, _sentinel("untouched-no-desc"))
    _config(tmp_path, _sentinel_rule(scope="changed"))
    _git_repo(tmp_path)
    changed.write_text(changed.read_text(encoding="utf-8").replace("version: 1.0.0", "version: 1.0.1"), encoding="utf-8")
    _write(tmp_path, _sentinel("new-untracked-no-desc"))

    result = _lint("--changed-since", "HEAD")
    assert result.exit_code == 1, result.output
    assert sorted(_custom_by_file(result.output)) == [
        "changed-no-desc.yml", "new-untracked-no-desc.yml",
    ], result.output


def test_cli_scope_all_flags_unchanged_files_too(tmp_path: Path) -> None:
    changed = _write(tmp_path, _sentinel("changed-no-desc"))
    _write(tmp_path, _sentinel("untouched-no-desc"))
    _config(tmp_path, _sentinel_rule(scope="all"))
    _git_repo(tmp_path)
    changed.write_text(changed.read_text(encoding="utf-8").replace("version: 1.0.0", "version: 1.0.1"), encoding="utf-8")
    result = _lint("--changed-since", "HEAD")
    assert sorted(_custom_by_file(result.output)) == [
        "changed-no-desc.yml", "untouched-no-desc.yml",
    ], result.output


def test_cli_changed_rules_inform_without_changed_since(tmp_path: Path) -> None:
    """A full lint (no base ref) shows a scope: changed rule's findings,
    as info, without enforcing them."""
    _write(tmp_path, _sentinel("no-desc"))
    _config(tmp_path, _sentinel_rule(scope="changed"))
    result = _lint()
    assert result.exit_code == 0, result.output
    lines = _custom_lines(result.output)
    assert len(lines) == 1 and " info " in lines[0] and "not enforced here" in lines[0], lines


def test_cli_bad_ref_is_an_error(tmp_path: Path) -> None:
    _write(tmp_path, _sentinel("rule-x", description="d"))
    _config(tmp_path, _sentinel_rule(scope="changed"))
    _git_repo(tmp_path)
    result = _lint("--changed-since", "no-such-ref")
    assert result.exit_code != 0
    assert "--changed-since" in result.output


@pytest.mark.parametrize("how", ["option", "env"])
def test_cli_bot_branch_custom_rules_only_inform(tmp_path: Path, how: str) -> None:
    _write(tmp_path, _sentinel("no-desc"))
    _config(tmp_path, _sentinel_rule(scope="all"))
    _git_repo(tmp_path)
    if how == "option":
        result = _lint("--pr-branch", "drift/auto-123", "--changed-since", "HEAD")
    else:
        result = _lint("--changed-since", "HEAD", env={"GITHUB_HEAD_REF": "collect/456"})
    assert result.exit_code == 0, result.output
    lines = _custom_lines(result.output)
    assert lines and all(" info " in l and "not enforced here" in l for l in lines), lines
    assert "pipeline pull request" in result.output


def test_skip_branches_is_still_read_as_bot_branches(tmp_path: Path) -> None:
    path = _config(tmp_path, "schema_version: 1\nskip_branches: [import/]\nrules: []\n")
    config, findings = load_custom_rules(path)
    assert findings == []
    assert config.bot_branches == ("import/",) == config.skip_branches


def test_bot_branches_and_skip_branches_together_is_custom000(tmp_path: Path) -> None:
    path = _config(tmp_path, "schema_version: 1\nbot_branches: [a/]\nskip_branches: [b/]\nrules: []\n")
    _, findings = load_custom_rules(path)
    assert _ids(findings) == ["CUSTOM000"]
    assert "not both" in findings[0].message


def test_scope_all_rule_is_enforced_on_unchanged_files_in_a_detections_only_pr(tmp_path: Path) -> None:
    edited = _write(tmp_path, _sentinel("edited", description="Detects brute force."))
    _write(tmp_path, _sentinel("untouched-no-desc"))
    _config(tmp_path, _sentinel_rule(scope="all"))
    _git_repo(tmp_path)
    edited.write_text(edited.read_text(encoding="utf-8").replace("version: 1.0.0", "version: 1.0.1"), encoding="utf-8")
    result = _lint("--changed-since", "HEAD")
    assert result.exit_code == 1, result.output
    assert "untouched-no-desc.yml" in _custom_by_file(result.output)


def test_cli_empty_skip_list_lints_bot_branches(tmp_path: Path) -> None:
    _write(tmp_path, _sentinel("no-desc"))
    _config(tmp_path, "skip_branches: []\n" + _sentinel_rule(scope="all"))
    result = _lint("--pr-branch", "drift/auto-123")
    assert result.exit_code == 1, result.output
    assert _custom_lines(result.output)


def test_cli_broken_config_still_reported_on_bot_branch(tmp_path: Path) -> None:
    _write(tmp_path, _sentinel("rule-x", description="d"))
    _config(tmp_path, "schema_version: 1\nrules: [\n")
    result = _lint("--pr-branch", "drift/auto-123")
    assert result.exit_code == 1, result.output
    assert "CUSTOM000" in result.output


def test_cli_custom_report_runs_everything_and_does_not_gate(tmp_path: Path) -> None:
    _write(tmp_path, _sentinel("no-desc-1"))
    _write(tmp_path, _sentinel("no-desc-2"))
    _write(tmp_path, _sentinel("fine", description="Detects brute force."))
    _config(tmp_path, _sentinel_rule(severity="error", scope="changed"))
    result = _lint("--custom-report", "--pr-branch", "drift/auto-1")
    assert result.exit_code == 0, result.output
    assert len([l for l in _custom_lines(result.output) if "error" in l]) == 2, result.output
    assert "CUSTOM-DESC: 2 file(s)" in result.output


def test_cli_custom_report_still_gates_on_a_broken_config(tmp_path: Path) -> None:
    _write(tmp_path, _sentinel("rule-x", description="d"))
    _config(tmp_path, "schema_version: 1\nrules: [\n")
    result = _lint("--custom-report")
    assert result.exit_code == 1, result.output


def test_shipped_example_is_valid() -> None:
    from contentops.lint.custom_rules import check_rule_paths
    example = Path(__file__).resolve().parents[2] / "config" / "lint_custom.yml.example"
    config, findings = load_custom_rules(example)
    assert findings == []
    assert [r.id for r in config.rules] == ["CUSTOM-DESC-DEFENDER", "CUSTOM-DESC-SENTINEL"]
    assert config.skip_branches == DEFAULT_SKIP_BRANCHES
    # A missing description warns; it does not fail the run.
    assert {r.severity for r in config.rules} == {"warning"}
    # Every example path is a model field, so it passes even in an empty repo.
    assert check_rule_paths(config.rules, []) == []


_SYNC_ALLOWLIST = Path(__file__).resolve().parents[2] / ".github" / "sync-allowlist.txt"


@pytest.mark.skipif(
    not _SYNC_ALLOWLIST.is_file(),
    reason="sync-allowlist.txt exists only in the source repo (the mirror strips it)",
)
def test_example_ships_to_the_public_mirror() -> None:
    """public-sync.yml copies only allowlisted paths; the example must be one."""
    lines = _SYNC_ALLOWLIST.read_text(encoding="utf-8").splitlines()
    assert "config/lint_custom.yml.example" in lines
    assert "config/lint_custom.yml" not in lines


def test_cli_explicit_missing_rules_file_is_an_error(tmp_path: Path) -> None:
    _write(tmp_path, _sentinel("rule-x", description="d"))
    result = _lint("--custom-rules", "config/nope.yml")
    assert result.exit_code == 2, result.output


@pytest.mark.parametrize("kinds", [[["sentinel_analytic"]], [{}], [None], [1]])
def test_a_kind_that_is_not_text_is_custom000_not_a_crash(tmp_path: Path, kinds) -> None:
    doc = {"schema_version": 1, "rules": [
        {"id": "CUSTOM-BAD", "kinds": kinds, "any_of": ["payload.description"]},
        {"id": "CUSTOM-GOOD", "kinds": ["sentinel_analytic"], "any_of": ["payload.description"]},
    ]}
    config, findings = load_custom_rules(_config(tmp_path, yaml.safe_dump(doc)))
    assert [r.id for r in config.rules] == ["CUSTOM-GOOD"]
    assert any(f.rule_id == "CUSTOM000" and "CUSTOM-BAD" in f.message and "kind" in f.message
               for f in findings), findings


def test_a_repeated_top_level_key_is_custom000(tmp_path: Path) -> None:
    # YAML keeps the last of two equal keys, which would drop CUSTOM-A
    # silently: a pasted second `rules:` block.
    body = """\
schema_version: 1
rules:
  - id: CUSTOM-A
    kinds: [sentinel_analytic]
    any_of: [payload.description]
builtin: {}
rules:
  - id: CUSTOM-B
    kinds: [sentinel_analytic]
    any_of: [payload.description]
"""
    _, findings = load_custom_rules(_config(tmp_path, body))
    problems = [f for f in findings if f.rule_id == "CUSTOM000"]
    assert problems and "rules" in problems[0].message and "more than once" in problems[0].message, findings
    assert problems[0].line == 7


def test_a_repeated_key_inside_a_rule_is_custom000(tmp_path: Path) -> None:
    body = """\
rules:
  - id: CUSTOM-A
    kinds: [sentinel_analytic]
    any_of: [payload.description]
    severity: error
    severity: info
"""
    _, findings = load_custom_rules(_config(tmp_path, body))
    assert any(f.rule_id == "CUSTOM000" and "severity" in f.message for f in findings), findings


@pytest.mark.parametrize("version", ["true", "1.0", "'1'"])
def test_schema_version_must_be_the_number_1(tmp_path: Path, version: str) -> None:
    _, findings = load_custom_rules(_config(tmp_path, f"schema_version: {version}\nrules: []\n"))
    assert any("schema_version" in f.message for f in findings), findings


def test_a_repeated_key_inside_a_merge_source_is_custom000(tmp_path: Path) -> None:
    body = """\
rules:
  - id: CUSTOM-A
    kinds: [sentinel_analytic]
    any_of: [payload.description]
    <<: {severity: error, severity: info}
"""
    _, findings = load_custom_rules(_config(tmp_path, body))
    assert any(f.rule_id == "CUSTOM000" and "severity" in f.message for f in findings), findings


def test_a_merge_may_still_be_overridden(tmp_path: Path) -> None:
    body = """\
defaults: &defaults {severity: error, scope: changed}
rules:
  - id: CUSTOM-A
    kinds: [sentinel_analytic]
    any_of: [payload.description]
    <<: *defaults
    severity: info
"""
    config, findings = load_custom_rules(_config(tmp_path, body))
    assert not [f for f in findings if "more than once" in f.message], findings
    assert [r.severity for r in config.rules] == ["info"]


def test_a_reused_rule_anchor_with_an_overridden_merge_is_valid(tmp_path: Path) -> None:
    # Loading CUSTOM-A flattens its merge in place; reusing the anchor
    # must not read the inherited and the overriding key as a repeat.
    body = """\
rules:
  - &base
    id: CUSTOM-A
    kinds: [sentinel_analytic]
    any_of: [payload.description]
    <<: {severity: error}
    severity: info
  - <<: *base
    id: CUSTOM-B
"""
    config, findings = load_custom_rules(_config(tmp_path, body))
    assert not [f for f in findings if "more than once" in f.message], findings
    assert [(r.id, r.severity) for r in config.rules] == [("CUSTOM-A", "info"), ("CUSTOM-B", "info")]


def test_two_merge_keys_in_one_mapping_is_custom000(tmp_path: Path) -> None:
    body = """\
rules:
  - id: CUSTOM-A
    kinds: [sentinel_analytic]
    any_of: [payload.description]
    <<: {severity: error}
    <<: {severity: info}
"""
    _, findings = load_custom_rules(_config(tmp_path, body))
    assert any(f.rule_id == "CUSTOM000" and "<<" in f.message for f in findings), findings


def test_one_merge_key_with_a_list_of_sources_is_valid(tmp_path: Path) -> None:
    body = """\
rules:
  - id: CUSTOM-A
    kinds: [sentinel_analytic]
    any_of: [payload.description]
    <<: [{severity: info}, {scope: all}]
"""
    config, findings = load_custom_rules(_config(tmp_path, body))
    assert findings == [], findings
    assert [(r.severity, r.scope) for r in config.rules] == [("info", "all")]


@pytest.mark.parametrize("rule_id", ["CUSTOM-A|B", "CUSTOM-A B", "CUSTOM-A\n::error::x", "CUSTOM-"])
def test_a_rule_id_with_other_characters_is_custom000(tmp_path: Path, rule_id: str) -> None:
    doc = {"rules": [
        {"id": rule_id, "kinds": ["sentinel_analytic"], "any_of": ["payload.description"]},
        {"id": "CUSTOM-Ok.2_x-y", "kinds": ["sentinel_analytic"], "any_of": ["payload.description"]},
    ]}
    config, findings = load_custom_rules(_config(tmp_path, yaml.safe_dump(doc)))
    assert [r.id for r in config.rules] == ["CUSTOM-Ok.2_x-y"]
    problems = [f for f in findings if f.rule_id == "CUSTOM000"]
    assert problems and all("\n" not in f.message for f in problems), findings


@pytest.mark.parametrize("rule_id", ["CUSTOM-_DESC", "CUSTOM-.DESC", "CUSTOM--DESC", "CUSTOM-9"])
def test_a_rule_id_may_start_its_name_with_any_allowed_character(tmp_path: Path, rule_id: str) -> None:
    doc = {"rules": [{"id": rule_id, "kinds": ["sentinel_analytic"], "any_of": ["payload.description"]}]}
    config, findings = load_custom_rules(_config(tmp_path, yaml.safe_dump(doc)))
    assert findings == [] and [r.id for r in config.rules] == [rule_id], findings
