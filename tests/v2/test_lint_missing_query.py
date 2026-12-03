# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0

"""KQL003 for a query field that is missing or null.

An empty / whitespace / comment-only query string was already KQL003.
A null or absent query field skipped every KQL rule, so lint passed and
only ``plan`` rejected the file with a schema error. Sentinel analytic
kinds that carry no query (Fusion, MLBehaviorAnalytics,
ThreatIntelligence, MicrosoftSecurityIncidentCreation) are exempt.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from contentops.lint.runner import lint_assets

_MISSING = object()


def _analytic(kind: str | None, query=_MISSING) -> dict:
    payload = {"displayName": "X", "severity": "Low"}
    if kind is not None:
        payload["kind"] = kind
    if query is not _MISSING:
        payload["query"] = query
    return {"asset": "sentinel_analytic", "payload": payload}


def _defender(query_condition=_MISSING) -> dict:
    payload = {
        "displayName": "X",
        "schedule": {"frequency": "PT1H"},
        "detectionAction": {"alertTemplate": {"title": "X", "severity": "medium"}},
    }
    if query_condition is not _MISSING:
        payload["queryCondition"] = query_condition
    return {"asset": "defender_custom_detection", "payload": payload}


def _simple(asset: str, query=_MISSING) -> dict:
    payload = {"displayName": "X"}
    if query is not _MISSING:
        payload["query"] = query
    return {"asset": asset, "payload": payload}


def _kql003(tmp_path: Path, doc: dict) -> list:
    folder = tmp_path / "detections" / doc["asset"]
    folder.mkdir(parents=True)
    envelope = {"id": "rule-x", "version": "1.0.0", "status": "production", **doc}
    (folder / "rule-x.yml").write_text(yaml.safe_dump(envelope), encoding="utf-8")
    linted = lint_assets(tmp_path / "detections")
    return [f for lf in linted for f in lf.findings if f.rule_id == "KQL003"]


@pytest.mark.parametrize("doc", [
    _analytic("Scheduled"),
    _analytic("Scheduled", query=None),
    _analytic("NRT"),
    _defender(),
    _defender({"queryText": None}),
    _defender({}),
    _simple("sentinel_hunting"),
    _simple("sentinel_parser", query=None),
], ids=[
    "scheduled-missing", "scheduled-null", "nrt-missing", "defender-no-querycondition",
    "defender-null", "defender-empty-querycondition", "hunting-missing", "parser-null",
])
def test_missing_or_null_query_is_kql003_error(tmp_path: Path, doc: dict) -> None:
    [finding] = _kql003(tmp_path, doc)
    assert finding.severity == "error"
    assert "missing" in finding.message


@pytest.mark.parametrize("kind", [
    "Fusion", "MLBehaviorAnalytics", "ThreatIntelligence", "MicrosoftSecurityIncidentCreation",
])
def test_analytic_kinds_without_a_query_are_exempt(tmp_path: Path, kind: str) -> None:
    assert _kql003(tmp_path, _analytic(kind)) == []


def test_analytic_without_kind_is_left_to_plan(tmp_path: Path) -> None:
    """Without ``kind`` the rule type is unknown; ``plan`` reports that."""
    assert _kql003(tmp_path, _analytic(None)) == []


def test_empty_string_is_still_reported_once(tmp_path: Path) -> None:
    [finding] = _kql003(tmp_path, _analytic("Scheduled", query="  \n"))
    assert finding.message == "query is empty"


def test_present_query_is_clean(tmp_path: Path) -> None:
    doc = _analytic("Scheduled", query="SecurityEvent\n| where TimeGenerated > ago(1h)\n")
    assert _kql003(tmp_path, doc) == []


@pytest.mark.parametrize("payload", [None, [], "text", 42], ids=["null", "list", "text", "number"])
def test_a_payload_that_is_not_a_mapping_does_not_stop_lint(tmp_path: Path, payload) -> None:
    # `payload:` left empty while a rule is being written, or a list by
    # mistake: lint reports the file like any other (its kind is unknown,
    # so KQL003 is left to plan) instead of crashing on the whole run.
    assert _kql003(tmp_path, {"asset": "sentinel_analytic", "payload": payload}) == []
