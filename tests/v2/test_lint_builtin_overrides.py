# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0

"""``builtin:`` in config/lint_custom.yml: a deployment's severity for
built-in warning and info rules.

A deployment can quiet built-in warnings it never acts on, or raise one
to an error. Built-in error rules can never be changed, and an override
never lowers a finding that was emitted as an error (META002-005
escalated by ``policy.scaffoldStrict``). The v2 conftest changes into
``tmp_path`` for every test.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from contentops.cli import cli
from contentops.lint.custom_rules import load_custom_rules


def _analytic(rule_id: str) -> dict:
    return {
        "id": rule_id, "version": "1.0.0", "asset": "sentinel_analytic", "status": "production",
        "payload": {
            "kind": "Scheduled", "displayName": rule_id, "severity": "Low", "description": "d",
            "query": "SecurityEvent\n| where TimeGenerated > ago(1h)\n",
            "queryFrequency": "PT1H", "queryPeriod": "PT1H",
            "triggerOperator": "GreaterThan", "triggerThreshold": 0,
        },
    }


def _setup(tmp_path: Path, rules_yaml: str) -> None:
    folder = tmp_path / "detections" / "sentinel_analytic"
    folder.mkdir(parents=True)
    (folder / "rule-a.yml").write_text(yaml.safe_dump(_analytic("rule-a")), encoding="utf-8")
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "lint_custom.yml").write_text(rules_yaml, encoding="utf-8")


def _lint(*args: str):
    return CliRunner().invoke(cli, ["lint", "--path", "detections", *args])


def _lines(output: str, rule_id: str) -> list[str]:
    return [l for l in output.splitlines() if l.strip().startswith(rule_id + " ")]


def test_lower_a_built_in_warning_to_info(tmp_path: Path) -> None:
    _setup(tmp_path, "schema_version: 1\nbuiltin:\n  META001: info\n")
    result = _lint("--fail-on-warn")
    lines = _lines(result.output, "META001")
    assert lines and all(" info " in l for l in lines), lines
    assert "config/lint_custom.yml" in lines[0]  # says where the severity came from


def test_raise_a_built_in_warning_to_error_fails_the_run(tmp_path: Path) -> None:
    _setup(tmp_path, "schema_version: 1\nbuiltin:\n  META004: error\n")
    result = _lint()
    assert result.exit_code == 1, result.output
    assert all(" error " in l for l in _lines(result.output, "META004"))


def test_without_overrides_nothing_changes(tmp_path: Path) -> None:
    _setup(tmp_path, "schema_version: 1\n")
    result = _lint()
    assert result.exit_code == 0
    assert all(" warning " in l for l in _lines(result.output, "META004"))


@pytest.mark.parametrize("body, needle", [
    ("builtin:\n  KQL001: warning\n", "KQL001"),          # an error rule
    ("builtin:\n  ENVELOPE001: info\n", "ENVELOPE001"),  # an error rule
    ("builtin:\n  NOPE001: info\n", "NOPE001"),          # unknown
    ("builtin:\n  META001: off\n", "off"),               # not a level
    ("builtin:\n  CUSTOM-DESC: info\n", "CUSTOM-DESC"),  # custom rules set their own
    ("builtin: [META001]\n", "builtin"),                 # not a mapping
])
def test_invalid_overrides_are_custom000(tmp_path: Path, body: str, needle: str) -> None:
    path = tmp_path / "lint_custom.yml"
    path.write_text("schema_version: 1\n" + body, encoding="utf-8")
    config, findings = load_custom_rules(path)
    assert [f.rule_id for f in findings] == ["CUSTOM000"], findings
    assert needle in findings[0].message
    assert config.builtin == {}


def test_valid_overrides_load(tmp_path: Path) -> None:
    path = tmp_path / "lint_custom.yml"
    path.write_text("schema_version: 1\nbuiltin:\n  META001: info\n  KQL009: error\n", encoding="utf-8")
    config, findings = load_custom_rules(path)
    assert findings == []
    assert config.builtin == {"META001": "info", "KQL009": "error"}


def test_an_escalated_error_is_never_lowered(tmp_path: Path, monkeypatch) -> None:
    """META002 is a warning, but policy.scaffoldStrict escalates it to an
    error; an override to info must not undo that."""
    class _Strict:
        def is_scaffold_strict(self) -> bool:
            return True

    monkeypatch.setattr("contentops.config.load_tenant_config", lambda *a, **k: _Strict())
    _setup(tmp_path, "schema_version: 1\nbuiltin:\n  META002: info\n")
    result = _lint()
    lines = _lines(result.output, "META002")
    assert lines and all(" error " in l for l in lines), lines
    assert result.exit_code == 1
