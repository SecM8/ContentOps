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


# ---------------------------------------------------------------------------
# Line numbers: KQL rules count lines within the query; lint reports them
# as lines of the envelope file
# ---------------------------------------------------------------------------

def _write_as_the_tool_does(root: Path, doc: dict) -> Path:
    """Envelopes written by collect / drift / new: multi-line text as
    ``|`` literal blocks (``contentops.utils.yaml_io``)."""
    from contentops.utils.yaml_io import dump_envelope_yaml
    path = _write(root, doc)
    path.write_text(dump_envelope_yaml(doc), encoding="utf-8")
    return path


def _line_of(path: Path, needle: str) -> int:
    for number, text in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if needle in text:
            return number
    raise AssertionError(f"{needle!r} not in {path}")


def _kql_annotation_line(output: str, rule_id: str = "KQL001") -> int:
    ann = [l for l in _annotations(output) if f"title={rule_id}::" in l]
    assert len(ann) == 1, ann
    return int(ann[0].split("line=")[1].split(",")[0])


def test_kql_annotation_points_at_the_query_line_in_the_file(tmp_path: Path) -> None:
    path = _write_as_the_tool_does(tmp_path, _sentinel("broken", query=_BROKEN_QUERY))
    assert "query: |" in path.read_text(encoding="utf-8")
    result = _lint("--annotations", "on")
    assert result.exit_code == 1, result.output
    expected = _line_of(path, "| where (EventID == 4625")
    assert expected > 2  # the query does not start at the top of the file
    assert _kql_annotation_line(result.output) == expected
    # The printed line agrees with the annotation.
    assert f"line {expected}:" in result.output


def test_a_one_line_query_is_annotated_on_its_own_line(tmp_path: Path) -> None:
    path = _write(tmp_path, _sentinel("broken", query="SecurityEvent | where (EventID == 4625"))
    result = _lint("--annotations", "on")
    assert _kql_annotation_line(result.output) == _line_of(path, "query:")


def test_a_folded_query_is_annotated_where_the_query_starts(tmp_path: Path) -> None:
    path = _write(tmp_path, _sentinel("broken"))
    text = path.read_text(encoding="utf-8")
    start = text.index("  query:")
    end = text.index("\n  queryFrequency")
    path.write_text(
        text[:start] + "  query: >\n    SecurityEvent\n    | where (EventID == 4625\n" + text[end + 1:],
        encoding="utf-8",
    )
    result = _lint("--annotations", "on")
    assert _kql_annotation_line(result.output) == _line_of(path, "SecurityEvent")


def test_a_defender_query_maps_to_its_own_field(tmp_path: Path) -> None:
    doc = {
        "id": "dfn", "version": "1.0.0", "asset": "defender_custom_detection",
        "status": "production",
        "payload": {
            "displayName": "dfn", "isEnabled": True,
            "queryCondition": {"queryText": "DeviceEvents\n| where (ActionType == 'x'\n"},
            "schedule": {"period": "1H"},
            "detectionAction": {"alertTemplate": {
                "title": "t", "severity": "low", "category": "Execution",
            }},
        },
    }
    path = _write_as_the_tool_does(tmp_path, doc)
    result = _lint("--annotations", "on")
    assert _kql_annotation_line(result.output) == _line_of(path, "| where (ActionType")


def test_a_quoted_multi_line_query_is_annotated_where_the_query_starts(tmp_path: Path) -> None:
    # yaml.safe_dump writes this query as a quoted scalar spread over
    # several lines; its lines do not map one to one.
    path = _write(tmp_path, _sentinel("broken", query=_BROKEN_QUERY))
    assert "query: 'SecurityEvent" in path.read_text(encoding="utf-8")
    result = _lint("--annotations", "on")
    assert _kql_annotation_line(result.output) == _line_of(path, "query:")


def test_yaml_error_lines_are_file_lines_already(tmp_path: Path) -> None:
    folder = tmp_path / "detections" / "sentinel_analytic"
    folder.mkdir(parents=True)
    (folder / "bad.yml").write_text("id: bad\nasset: sentinel_analytic\npayload: [\n", encoding="utf-8")
    result = _lint("--annotations", "on")
    ann = [l for l in _annotations(result.output) if "ENVELOPE001" in l]
    assert ann and "line=4" in ann[0], ann


def test_strict_findings_are_mapped_and_not_duplicated(tmp_path: Path) -> None:
    # KQL101 (`| take`) comes from the Python strict rules, which plain
    # lint already runs; --strict must not report it a second time.
    path = _write_as_the_tool_does(tmp_path, _sentinel("takes", query="SecurityEvent\n| take 10\n"))
    result = _lint("--annotations", "on", "--strict", "--fail-on-warn")
    ann = [l for l in _annotations(result.output) if "title=KQL101::" in l]
    assert len(ann) == 1, result.output
    assert f"line={_line_of(path, '| take 10')}," in ann[0]
    printed = [l for l in result.output.splitlines() if l.strip().startswith("KQL101")]
    assert len(printed) == 1, result.output


def test_a_repeated_query_key_is_placed_where_yaml_reads_it(tmp_path: Path) -> None:
    # YAML keeps the last of two equal keys; the line must follow it.
    path = _write_as_the_tool_does(tmp_path, _sentinel("twice"))
    text = path.read_text(encoding="utf-8")
    path.write_text(
        text.replace("  queryFrequency:", "  query: |\n    SecurityEvent\n    | where (EventID == 4625\n  queryFrequency:", 1),
        encoding="utf-8",
    )
    result = _lint("--annotations", "on")
    lines = path.read_text(encoding="utf-8").splitlines()
    expected = max(i for i, l in enumerate(lines, 1) if "| where (EventID == 4625" in l)
    assert _kql_annotation_line(result.output) == expected


def test_a_query_inherited_through_a_merge_keeps_its_line(tmp_path: Path) -> None:
    path = _write_as_the_tool_does(tmp_path, _sentinel("merged"))
    text = path.read_text(encoding="utf-8")
    start = text.index("  query: |")
    end = text.index("  queryFrequency:")
    path.write_text(
        text[:start]
        + "  <<:\n    query: |\n      SecurityEvent\n      | where (EventID == 4625\n"
        + text[end:],
        encoding="utf-8",
    )
    result = _lint("--annotations", "on")
    assert "KQL001" in result.output, result.output
    assert _kql_annotation_line(result.output) == _line_of(path, "| where (EventID == 4625")


def test_annotations_from_a_subfolder_name_the_repository_path(tmp_path: Path, monkeypatch) -> None:
    _write(tmp_path, _sentinel("broken", query=_BROKEN_QUERY))
    _git_repo(tmp_path)
    monkeypatch.chdir(tmp_path / "detections")
    result = CliRunner().invoke(
        cli, ["lint", "--path", "sentinel_analytic", "--annotations", "on"],
        env={"GITHUB_HEAD_REF": "", "GITHUB_ACTIONS": ""},
    )
    ann = [l for l in _annotations(result.output) if "KQL001" in l]
    assert ann and "file=detections/sentinel_analytic/broken.yml," in ann[0], ann


def _levels(lines: list[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in lines:
        out.setdefault(line.split(" ", 1)[0].split("::", 2)[1], []).append(line)
    return out


def test_annotations_keep_the_important_findings_within_githubs_limit(tmp_path: Path) -> None:
    # GitHub keeps the first 10 annotations of each level per step. Each
    # file without a metadata block brings several META warnings; the
    # KQL warnings must not be the ones that fall off.
    for i in range(3):
        _write_as_the_tool_does(tmp_path, _sentinel(f"takes-{i}", query="SecurityEvent\n| take 10\n"))
    result = _lint("--annotations", "on", "--fail-on-warn")
    levels = _levels(_annotations(result.output))
    warnings = levels.get("warning", [])
    assert len(warnings) == 10, warnings
    assert sum("title=KQL101::" in l for l in warnings) == 3, warnings
    assert any("more" in l for l in levels.get("notice", [])), levels.get("notice")


def test_a_notice_slot_stays_free_for_the_left_out_count() -> None:
    from contentops.lint.annotations import omitted_notice, select_annotations
    items = [(Path("a.yml"), LintFinding("META006", "info", f"n{i}")) for i in range(12)]
    kept, omitted = select_annotations(items)
    # 9 notices plus the one that says 3 were left out: GitHub keeps 10.
    assert len(kept) == 9 and omitted == {"notice": 3}
    assert "3 more finding(s)" in omitted_notice(omitted)
