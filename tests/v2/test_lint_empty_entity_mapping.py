# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0

"""PAYLOAD016: a Defender entity-mapping entry that names no query column.

Graph refuses such an entry on write (400 "Entity mapping for 'Process'
is invalid. Set non-empty column values for all fields in at least one of
these combinations: sha1Column; sha256Column; idColumn;
commandLineColumn."), although it can return one on read, so a rule
imported from the tenant can carry it. An empty entry maps nothing, so
removing it never changes an alert. The rule fires only when
``entityMappings`` is the property a deploy sends.
"""

from __future__ import annotations

from contentops.core.asset import Asset
from contentops.lint.payload import lint_payload

D = Asset.DEFENDER_CUSTOM_DETECTION


def _payload(**mappings: list) -> dict:
    entity_mappings = {
        "hosts": [{"deviceIdColumn": "DeviceId", "nameColumn": "", "netBiosNameColumn": ""}],
        "accounts": [],
        "processes": [],
        "files": [],
    }
    entity_mappings.update(mappings)
    return {
        "displayName": "X",
        "queryCondition": {"queryText": "DeviceProcessEvents | take 1"},
        "detectionAction": {"alertTemplate": {"title": "X", "entityMappings": entity_mappings}},
    }


def _p016(payload: dict, asset: Asset = D) -> list:
    return [f for f in lint_payload(payload, asset=asset) if f.rule_id == "PAYLOAD016"]


def test_empty_process_entry_is_an_error_naming_the_collection() -> None:
    findings = _p016(_payload(processes=[{"sha1Column": "", "sha256Column": ""}]))
    assert len(findings) == 1
    assert findings[0].severity == "error"
    assert "entityMappings.processes[0]" in findings[0].message


def test_every_empty_entry_is_reported_once() -> None:
    empty = {"sha1Column": "", "sha256Column": ""}
    findings = _p016(_payload(
        processes=[empty, {"sha1Column": "SHA1", "sha256Column": ""}, dict(empty)],
        files=[{"nameColumn": "  ", "sha1Column": None}],
    ))
    paths = sorted(f.message.split("`")[1] for f in findings)
    assert paths == ["entityMappings.files[0]", "entityMappings.processes[0]", "entityMappings.processes[2]"]


def test_entries_with_one_named_column_and_empty_lists_are_silent() -> None:
    assert _p016(_payload(
        processes=[{"sha1Column": "InitiatingProcessSHA1", "sha256Column": ""}],
        files=[{"sha1Column": "", "sha256Column": "SHA256"}],
    )) == []


def test_odata_annotation_is_not_a_column() -> None:
    entry = {"@odata.type": "#microsoft.graph.security.processEntityMapping", "sha1Column": ""}
    assert len(_p016(_payload(processes=[entry]))) == 1


def test_silent_when_impacted_assets_is_the_property_sent() -> None:
    # entityMappings has no named column at all, so the deploy sends
    # impactedAssets and drops entityMappings: the empty entry never
    # reaches Graph.
    payload = _payload(
        hosts=[{"deviceIdColumn": "", "nameColumn": ""}],
        processes=[{"sha1Column": "", "sha256Column": ""}],
    )
    payload["detectionAction"]["alertTemplate"]["impactedAssets"] = [
        {"@odata.type": "#microsoft.graph.security.impactedDeviceAsset", "identifier": "deviceId"},
    ]
    assert _p016(payload) == []


def test_other_asset_kinds_and_odd_shapes_are_ignored() -> None:
    payload = _payload(processes=[{"sha1Column": ""}])
    assert _p016(payload, asset=Asset.SENTINEL_ANALYTIC) == []
    odd = _payload(processes="not-a-list", files=["not-a-dict"])
    assert _p016(odd) == []


def test_an_entry_with_no_keys_at_all_is_empty_too() -> None:
    assert len(_p016(_payload(files=[{}]))) == 1
