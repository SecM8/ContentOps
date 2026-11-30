# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0

"""Tests for GitHub Actions annotations printed by ``contentops lint``.

An annotation line (``::error file=...::message``) makes GitHub show the
finding on the file in the pull request diff instead of only in the job
log. The v2 conftest changes into ``tmp_path`` for every test.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from contentops.cli import cli
from contentops.lint.annotations import format_annotation
from contentops.lint.kql import LintFinding


def _sentinel(rule_id: str, *, description=None, query=None) -> dict:
    payload = {
        "kind": "Scheduled", "displayName": rule_id, "severity": "Low",
        "query": query or "SecurityEvent\n| where TimeGenerated > ago(1h)\n",
        "queryFrequency": "PT1H", "queryPeriod": "PT1H",
        "triggerOperator": "GreaterThan", "triggerThreshold": 0,
    }
    if description is not None:
        payload["description"] = description
    return {
        "id": rule_id, "version": "1.0.0",
        "asset": "sentinel_analytic", "status": "production",
        "payload": payload,
    }


def _write(root: Path, doc: dict) -> Path:
    folder = root / "detections" / doc["asset"]
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{doc['id']}.yml"
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return path


def _git_repo(root: Path) -> None:
    for args in (
        ("init", "-q"), ("config", "user.email", "t@example.com"),
        ("config", "user.name", "t"), ("config", "commit.gpgsign", "false"),
        ("add", "-A"), ("commit", "-q", "-m", "base"),
    ):
        subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def _lint(*args: str, env: dict | None = None):
    base = {"GITHUB_HEAD_REF": "", "GITHUB_ACTIONS": ""}
    base.update(env or {})
    return CliRunner().invoke(cli, ["lint", "--path", "detections", *args], env=base)


def _annotations(output: str) -> list[str]:
    return [line for line in output.splitlines() if line.startswith("::")]


# A query with an unbalanced bracket: KQL001, severity error.
_BROKEN_QUERY = "SecurityEvent\n| where (EventID == 4625\n"


# ---------------------------------------------------------------------------
# format_annotation
# ---------------------------------------------------------------------------

def test_format_error_with_line(tmp_path: Path) -> None:
    path = tmp_path / "detections" / "a.yml"
    finding = LintFinding(rule_id="KQL001", severity="error", message="Unbalanced (", line=7)
    assert format_annotation(path, finding, repo_root=tmp_path) == (
        "::error file=detections/a.yml,line=7,title=KQL001::Unbalanced ("
    )


@pytest.mark.parametrize("severity, command", [("warning", "warning"), ("info", "notice")])
def test_format_severity_mapping_and_no_line(tmp_path: Path, severity: str, command: str) -> None:
    finding = LintFinding(rule_id="META002", severity=severity, message="m")
    line = format_annotation(tmp_path / "x.yml", finding, repo_root=tmp_path)
    assert line == f"::{command} file=x.yml,title=META002::m"


def test_format_escapes_message_and_properties(tmp_path: Path) -> None:
    finding = LintFinding(
        rule_id="CUSTOM-A,B:C", severity="error",
        message="100% bad\r\n::warning::injected",
    )
    line = format_annotation(tmp_path / "x.yml", finding, repo_root=tmp_path)
    assert "\n" not in line and "\r" not in line
    assert line == (
        "::error file=x.yml,title=CUSTOM-A%2CB%3AC::100%25 bad%0D%0A::warning::injected"
    )


def test_format_path_outside_repo_root_is_kept(tmp_path: Path) -> None:
    other = Path("/elsewhere/a.yml")
    finding = LintFinding(rule_id="KQL001", severity="error", message="m")
    line = format_annotation(other, finding, repo_root=tmp_path)
    assert "file=" in line and "a.yml" in line


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def test_no_annotations_outside_actions(tmp_path: Path) -> None:
    _write(tmp_path, _sentinel("broken-rule", query=_BROKEN_QUERY))
    result = _lint()
    assert result.exit_code == 1
    assert _annotations(result.output) == []


def test_auto_annotates_gating_findings_in_actions(tmp_path: Path) -> None:
    _write(tmp_path, _sentinel("broken-rule", query=_BROKEN_QUERY))
    result = _lint(env={"GITHUB_ACTIONS": "true"})
    assert result.exit_code == 1
    lines = _annotations(result.output)
    assert lines, result.output
    assert all(line.startswith("::error ") for line in lines), lines
    assert any("title=KQL001" in line for line in lines)
    assert all("broken-rule.yml" in line for line in lines)


@pytest.mark.parametrize("flag, env, expected", [
    ("on", "", True), ("off", "true", False), ("auto", "true", True), ("auto", "", False),
])
def test_annotations_option(tmp_path: Path, flag: str, env: str, expected: bool) -> None:
    _write(tmp_path, _sentinel("broken-rule", query=_BROKEN_QUERY))
    result = _lint("--annotations", flag, env={"GITHUB_ACTIONS": env})
    assert bool(_annotations(result.output)) is expected


def test_without_changed_since_only_gating_findings_are_annotated(tmp_path: Path) -> None:
    # A clean query still carries META warnings (no metadata block).
    _write(tmp_path, _sentinel("clean-rule"))
    result = _lint("--annotations", "on")
    assert result.exit_code == 0, result.output
    assert _annotations(result.output) == []


def test_with_changed_since_changed_files_get_every_finding(tmp_path: Path) -> None:
    changed = _write(tmp_path, _sentinel("changed-rule"))
    _write(tmp_path, _sentinel("untouched-rule"))
    _write(tmp_path, _sentinel("untouched-broken", query=_BROKEN_QUERY))
    _git_repo(tmp_path)
    changed.write_text(
        changed.read_text(encoding="utf-8").replace("version: 1.0.0", "version: 1.0.1"),
        encoding="utf-8",
    )
    result = _lint("--annotations", "on", "--changed-since", "HEAD")
    lines = _annotations(result.output)
    # Every finding on the changed file, including warnings.
    assert any("changed-rule.yml" in l and l.startswith("::warning ") for l in lines), lines
    # A detections-only PR is linted on what it changes: untouched files,
    # even one with an error, are neither shown, annotated nor enforced.
    assert not any("untouched-broken.yml" in l or "untouched-rule.yml" in l for l in lines), lines
    assert result.exit_code == 0, result.output


def test_full_scope_annotates_gating_findings_on_untouched_files(tmp_path: Path) -> None:
    changed = _write(tmp_path, _sentinel("changed-rule"))
    _write(tmp_path, _sentinel("untouched-broken", query=_BROKEN_QUERY))
    _git_repo(tmp_path)
    changed.write_text(
        changed.read_text(encoding="utf-8").replace("version: 1.0.0", "version: 1.0.1"),
        encoding="utf-8",
    )
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "notes.txt").write_text("x", encoding="utf-8")  # not a detection
    subprocess.run(["git", "-C", str(tmp_path), "add", "config/notes.txt"], check=True, capture_output=True)
    result = _lint("--annotations", "on", "--changed-since", "HEAD")
    lines = _annotations(result.output)
    assert any("untouched-broken.yml" in l and l.startswith("::error ") for l in lines), lines
    assert not any("untouched-broken.yml" in l and not l.startswith("::error ") for l in lines), lines
    assert result.exit_code == 1


def test_custom000_is_annotated(tmp_path: Path) -> None:
    _write(tmp_path, _sentinel("rule-x", description="d"))
    rules = tmp_path / "config" / "lint_custom.yml"
    rules.parent.mkdir()
    rules.write_text("schema_version: 1\nrules: [\n", encoding="utf-8")
    result = _lint("--annotations", "on")
    lines = _annotations(result.output)
    assert any("title=CUSTOM000" in l and "config/lint_custom.yml" in l for l in lines), lines


def test_custom_report_findings_are_not_annotated(tmp_path: Path) -> None:
    _write(tmp_path, _sentinel("no-desc"))
    rules = tmp_path / "config" / "lint_custom.yml"
    rules.parent.mkdir()
    rules.write_text(
        "schema_version: 1\nrules:\n  - id: CUSTOM-DESC\n    kinds: [sentinel_analytic]\n"
        "    any_of: [payload.description]\n",
        encoding="utf-8",
    )
    result = _lint("--annotations", "on", "--custom-report")
    assert result.exit_code == 0, result.output
    assert not any("CUSTOM-DESC" in l for l in _annotations(result.output))


def test_annotations_never_change_the_exit_code(tmp_path: Path) -> None:
    _write(tmp_path, _sentinel("broken-rule", query=_BROKEN_QUERY))
    _write(tmp_path, _sentinel("clean-rule"))
    off = _lint("--annotations", "off")
    on = _lint("--annotations", "on")
    assert off.exit_code == on.exit_code == 1
    _write(tmp_path, _sentinel("broken-rule"))  # fixed
    assert _lint("--annotations", "off").exit_code == _lint("--annotations", "on").exit_code == 0


def test_bad_changed_since_does_not_break_annotations_without_custom_rules(tmp_path: Path) -> None:
    """Annotations are best effort: with no custom rules needing the diff,
    an unresolvable ref only drops the changed-file annotations."""
    _write(tmp_path, _sentinel("broken-rule", query=_BROKEN_QUERY))
    _git_repo(tmp_path)
    result = _lint("--annotations", "on", "--changed-since", "no-such-ref")
    assert result.exit_code == 1, result.output  # the KQL001 error, not a crash
    assert any("title=KQL001" in l for l in _annotations(result.output))
