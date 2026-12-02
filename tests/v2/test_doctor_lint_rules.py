# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0

"""`contentops doctor` and the custom lint rules file.

A new deployment gets only ``config/lint_custom.yml.example`` (the
public mirror never carries a real ``config/*.yml``). ``doctor`` says so
(WARN: optional) and ``doctor --fix`` copies the example into place; a
broken rules file is a FAIL, because ``contentops lint`` fails on it too.
The v2 conftest changes into ``tmp_path`` for every test.
"""

from __future__ import annotations

from pathlib import Path

from contentops.devex.doctor import (
    CheckResult,
    _check_lint_custom_rules,
    apply_safe_fixes,
)

_EXAMPLE = """\
schema_version: 1
rules:
  - id: CUSTOM-DESC
    kinds: [sentinel_analytic]
    any_of: [payload.description]
    severity: warning
"""


def _config_dir(tmp_path: Path) -> Path:
    d = tmp_path / "config"
    d.mkdir(exist_ok=True)
    return d


def test_missing_rules_file_is_a_warning_that_names_the_fix(tmp_path: Path) -> None:
    (_config_dir(tmp_path) / "lint_custom.yml.example").write_text(_EXAMPLE, encoding="utf-8")
    result = _check_lint_custom_rules()
    assert result.name == "lint_custom_rules"
    assert result.status == "WARN"
    assert "doctor --fix" in result.detail


def test_valid_rules_file_passes_with_a_count(tmp_path: Path) -> None:
    (_config_dir(tmp_path) / "lint_custom.yml").write_text(_EXAMPLE, encoding="utf-8")
    result = _check_lint_custom_rules()
    assert result.status == "PASS"
    assert "1 rule" in result.detail


def test_broken_rules_file_fails(tmp_path: Path) -> None:
    (_config_dir(tmp_path) / "lint_custom.yml").write_text("rules: [unclosed\n", encoding="utf-8")
    result = _check_lint_custom_rules()
    assert result.status == "FAIL"
    assert "CUSTOM000" in result.detail or "does not parse" in result.detail


def test_fix_copies_the_example(tmp_path: Path) -> None:
    (_config_dir(tmp_path) / "lint_custom.yml.example").write_text(_EXAMPLE, encoding="utf-8")
    [fix] = apply_safe_fixes([CheckResult("lint_custom_rules", "WARN")])
    assert fix.applied
    assert (tmp_path / "config" / "lint_custom.yml").read_text(encoding="utf-8") == _EXAMPLE
    assert _check_lint_custom_rules().status == "PASS"


def test_fix_dry_run_writes_nothing(tmp_path: Path) -> None:
    (_config_dir(tmp_path) / "lint_custom.yml.example").write_text(_EXAMPLE, encoding="utf-8")
    [fix] = apply_safe_fixes([CheckResult("lint_custom_rules", "WARN")], dry_run=True)
    assert not fix.applied and "would copy" in fix.action
    assert not (tmp_path / "config" / "lint_custom.yml").exists()


def test_fix_never_overwrites_an_existing_file(tmp_path: Path) -> None:
    d = _config_dir(tmp_path)
    (d / "lint_custom.yml.example").write_text(_EXAMPLE, encoding="utf-8")
    (d / "lint_custom.yml").write_text("rules: [unclosed\n", encoding="utf-8")  # broken, but theirs
    [fix] = apply_safe_fixes([CheckResult("lint_custom_rules", "FAIL")])
    assert not fix.applied
    assert (d / "lint_custom.yml").read_text(encoding="utf-8") == "rules: [unclosed\n"


def test_fix_without_an_example_explains(tmp_path: Path) -> None:
    [fix] = apply_safe_fixes([CheckResult("lint_custom_rules", "WARN")])
    assert not fix.applied
    assert "lint_custom.yml.example" in fix.action


def test_doctor_runs_the_check() -> None:
    from contentops.devex.doctor import run_checks
    names = [r.name for r in run_checks()]
    assert "lint_custom_rules" in names


def test_a_path_typo_fails_doctor_as_it_fails_lint(tmp_path: Path) -> None:
    (_config_dir(tmp_path) / "lint_custom.yml").write_text(
        _EXAMPLE.replace("payload.description", "payload.descriptionText"), encoding="utf-8",
    )
    rule = tmp_path / "detections" / "sentinel_analytic" / "r.yml"
    rule.parent.mkdir(parents=True)
    rule.write_text(
        "id: r\nversion: 1.0.0\nasset: sentinel_analytic\nstatus: production\n"
        "payload:\n  kind: Scheduled\n  displayName: r\n  severity: Low\n"
        "  query: SecurityEvent\n  description: d\n",
        encoding="utf-8",
    )
    result = _check_lint_custom_rules()
    assert result.status == "FAIL", result
    assert "payload.description" in result.detail  # the suggestion


def test_doctor_detail_stays_on_one_line(tmp_path: Path) -> None:
    # A rule id with a line break must not reach the log as a new line
    # (a line starting with :: is a GitHub workflow command).
    (_config_dir(tmp_path) / "lint_custom.yml").write_text(
        'rules:\n  - id: "CUSTOM-A\\n::error::injected"\n'
        "    kinds: [sentinel_analytic]\n    any_of: [payload.description]\n",
        encoding="utf-8",
    )
    result = _check_lint_custom_rules()
    assert result.status == "FAIL", result
    assert "\n" not in result.detail and "::error" not in result.detail, result.detail
