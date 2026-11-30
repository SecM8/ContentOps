# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0

"""Lint runner — walks discovered assets and dispatches KQL bodies to rules."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from contentops.core.asset import KQL_FIELDS_BY_ASSET, NON_DETECTION_ASSETS, Asset
from contentops.core.discovery import iter_loaded_assets
from contentops.core.handler import LoadedAsset
from contentops.core.metadata import RuleMetadata
from contentops.lint.custom_rules import CustomLintRun, check_rule_paths, lint_custom
from contentops.lint.kql import LintFinding, lint_kql
from contentops.lint.metadata_rules import _SUPPORT_ASSET_META_RULES, lint_metadata
from contentops.lint.payload import lint_payload
from contentops.lint.support_assets import (
    lint_support_asset_payload,
    lint_support_assets_repo,
)
from contentops.lint.snippets import (
    lint_kql_placeholders,
    lint_overrides_directory,
)


def _is_placeholder(value: str) -> bool:
    """Return True if a string is a scaffold-style TODO placeholder.

    Single source of truth: delegates to
    ``metadata_rules._is_template_placeholder`` so the runner and the
    per-field META008 check agree on what counts as a placeholder.
    Without this, the runner's permissive ``s.startswith("todo")``
    treated legitimate prose like ``"todo: implement alerting"`` as
    empty, then escalated strict mode unnecessarily.
    """
    from contentops.lint.metadata_rules import _is_template_placeholder
    return _is_template_placeholder(value)


def _has_partial_authoring(metadata: RuleMetadata | None) -> bool:
    """Return True iff the envelope carries SOME but not all T.3 fields.

    The graduated ``scaffoldStrict`` policy (Phase 2.2b) says: once the
    operator has started authoring T.3 fields (description /
    attackDescription / references / falsePositives), the lint runner
    escalates META002-005 severity to error so the four fields are
    filled together. Collected envelopes carrying no T.3 content stay
    lenient until the tenant flips ``scaffoldStrict`` globally — this
    is the back-pressure that keeps the G24 backlog drainable without
    every PR going red.

    Scaffold TODO placeholders (``TODO (METAxxx): ...``) are treated
    as empty so a freshly-scaffolded envelope doesn't immediately
    fail lint — the operator gets the same gentle warnings as a
    collected envelope until they start replacing placeholders with
    real content.

    Returns False for:
      * metadata is None (collected envelope, no authoring at all);
      * all four T.3 fields empty / placeholder (lenient: still
        waiting for the operator to start authoring);
      * all four T.3 fields populated (envelope is fully authored;
        no findings to escalate).

    Returns True only in the partial-authoring middle ground: at
    least one T.3 field has real content AND at least one is missing
    or still a placeholder.
    """
    if metadata is None:
        return False

    def _str_filled(s: str | None) -> bool:
        return bool(s and s.strip() and not _is_placeholder(s))

    populated = sum(
        1 for present in (
            _str_filled(metadata.description),
            _str_filled(metadata.attackDescription),
            bool(metadata.references),
            bool(metadata.falsePositives),
        ) if present
    )
    return 0 < populated < 4


# Backwards-compatible alias so any external importer of the old name
# keeps working. The single source of truth lives in
# ``contentops.core.asset.KQL_FIELDS_BY_ASSET`` (consolidated as part of
# the cross-phase review follow-ups).
_KQL_FIELD_BY_ASSET = KQL_FIELDS_BY_ASSET


@dataclass
class LintedFile:
    path: Path
    # ``None`` for snippet-file findings (KQLOVERRIDE004) under
    # ``overrides/`` -- those files don't have an Asset kind -- and for
    # envelopes that don't load (ENVELOPE001). Verified no consumer
    # dispatches on ``asset``; only ``findings`` is read.
    asset: Asset | None
    findings: list[LintFinding] = field(default_factory=list)


def _extract_query(payload: dict[str, Any], dotted: str) -> str | None:
    cur: Any = payload
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur if isinstance(cur, str) else None


def _query_for(loaded: LoadedAsset) -> str | None:
    fields = _KQL_FIELD_BY_ASSET.get(loaded.envelope.asset)
    if not fields:
        return None
    for f in fields:
        q = _extract_query(loaded.payload, f)
        if q is not None:
            return q
    return None


def _query_required(loaded: LoadedAsset) -> bool:
    """True when this envelope's kind must carry a KQL query.

    Sentinel analytic kinds whose model has no required ``query``
    (Fusion, MLBehaviorAnalytics, ThreatIntelligence,
    MicrosoftSecurityIncidentCreation) are exempt; an analytic without a
    known ``kind`` is left to ``plan``, which reports the kind itself."""
    asset = loaded.envelope.asset
    if asset not in _KQL_FIELD_BY_ASSET:
        return False
    if asset is Asset.SENTINEL_ANALYTIC:
        from contentops.models import _SENTINEL_KIND_TO_MODEL
        model = _SENTINEL_KIND_TO_MODEL.get(loaded.payload.get("kind"))
        if model is None:
            return False
        field_info = model.model_fields.get("query")
        return field_info is not None and field_info.is_required()
    return True


def _missing_query_finding(loaded: LoadedAsset) -> LintFinding:
    """KQL003 for a query field that is absent, null or not text. An
    empty string is KQL003 from ``lint_kql`` ("query is empty")."""
    fields = " or ".join(f"payload.{f}" for f in _KQL_FIELD_BY_ASSET[loaded.envelope.asset])
    return LintFinding(
        rule_id="KQL003",
        severity="error",
        message=f"query is missing: {fields} holds no KQL text.",
    )


def _load_error_finding(exc: Exception) -> LintFinding:
    """ENVELOPE001 -- a YAML file under ``detections/`` that doesn't load
    as an envelope. ``plan`` / ``apply`` only echo "load error" and skip
    it, so without this finding a broken file passed lint and silently
    never deployed. The message is one line: the YAML problem (with its
    line), the first validation error, or the missing key."""
    line: int | None = None
    if isinstance(exc, yaml.YAMLError):
        mark = getattr(exc, "problem_mark", None)
        if mark is not None:
            line = mark.line + 1
        detail = f"YAML does not parse: {getattr(exc, 'problem', None) or exc}"
    elif isinstance(exc, ValidationError):
        errors = exc.errors()
        first = errors[0] if errors else {}
        # RuleMetadata validates the ``metadata:`` block, EnvelopeV2 the top level.
        block = "metadata" if exc.title in ("RuleMetadata", "SupportAssetMetadata") else ""
        field_path = ".".join(str(part) for part in first.get("loc", ()))
        loc = ".".join(part for part in (block, field_path) if part)
        msg = first.get("msg", "invalid")
        detail = f"{loc}: {msg}" if loc else msg
        if len(errors) > 1:
            detail += f" (+{len(errors) - 1} more)"
    elif isinstance(exc, KeyError):
        detail = f"missing required key {exc.args[0]!r}" if exc.args else "missing required key"
    elif isinstance(exc, UnicodeDecodeError):
        detail = "not UTF-8 text"
    else:
        detail = str(exc) or type(exc).__name__
    detail = " ".join(detail.split())
    return LintFinding(
        rule_id="ENVELOPE001",
        severity="error",
        message=f"Envelope does not load ({detail}); plan and apply skip this file.",
        line=line,
    )


def _is_other_kind(path: Path, asset_filter: Asset) -> bool:
    """True when ``path`` names a valid asset kind other than
    ``asset_filter``, so ``lint --asset`` can leave its load error to a
    run for that kind. A file whose kind can't be read is reported."""
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        return isinstance(raw, dict) and Asset(raw.get("asset")) != asset_filter
    except Exception:  # noqa: BLE001 -- unreadable or no valid kind: report it
        return False


def lint_assets(
    detections_path: Path,
    *,
    asset_filter: Asset | None = None,
    strict_policy: bool = False,
    custom: CustomLintRun | None = None,
) -> list[LintedFile]:
    """Lint every asset under ``detections_path``.

    ``strict_policy`` is the resolved tenant.policy.scaffoldStrict
    value. When True, META002-005 are emitted at error severity
    (CI-blocking); when False they stay as warnings. The default of
    False here exists so call sites that don't load tenant.yml (e.g.
    unit tests, the snippets-only path) stay lenient — the lint CLI
    flips it via ``cfg.is_scaffold_strict()``.

    A file that doesn't load as an envelope is reported as an
    ENVELOPE001 error in discovery order, not skipped.

    ``custom`` applies the user-defined rules from
    ``config/lint_custom.yml`` (see ``contentops.lint.custom_rules``).
    ``None`` (the default, used by ``contentops new`` and unit tests)
    applies none. Problems with the rules file are reported as one
    ``LintedFile`` for ``custom.config_path``.
    """
    results: list[LintedFile] = []
    # Support-asset envelopes, collected for the repo-wide pass
    # (PAYLOAD007 dangling references, PAYLOAD009 duplicate order).
    support_loaded: list[LoadedAsset] = []
    all_loaded: list[LoadedAsset] = []

    def _load_error(path: Path, exc: Exception) -> None:
        if asset_filter is not None and _is_other_kind(path, asset_filter):
            return
        results.append(LintedFile(path=path, asset=None, findings=[_load_error_finding(exc)]))

    for loaded in iter_loaded_assets(detections_path, on_error=_load_error):
        # Every kind feeds the repo-wide pass below (a `playbook:`
        # reference resolves against the playbook envelopes even when
        # only automation rules are linted); only the filtered kind is
        # linted and reported.
        all_loaded.append(loaded)
        if asset_filter is not None and loaded.envelope.asset != asset_filter:
            continue

        kind = loaded.envelope.asset.value
        findings: list[LintFinding] = []

        findings.extend(lint_payload(
            loaded.payload, asset=loaded.envelope.asset,
        ))

        # META001-007 — envelope-metadata rules. META002-005 escalate
        # to error severity when strict_policy is on; META001/006/007
        # stay at their inherent severity regardless. See
        # contentops/lint/metadata_rules.py for the per-rule logic.
        #
        # Phase 2.2b — graduated scaffoldStrict: when the envelope is in
        # the partial-authoring middle ground (at least one T.3 field
        # populated, at least one missing), escalate to strict even when
        # the tenant policy is lenient. Forces partially-authored rules
        # to finish; leaves collected envelopes alone.
        effective_strict = strict_policy or _has_partial_authoring(loaded.envelope.metadata)
        meta_findings = lint_metadata(loaded, strict_policy=effective_strict)
        if loaded.envelope.asset in NON_DETECTION_ASSETS:
            # Support assets (automation rules, playbooks) keep only the
            # freshness / description / placeholder rules; the attack
            # narrative + FP catalogue rules are detection-only.
            meta_findings = (
                f for f in meta_findings if f.rule_id in _SUPPORT_ASSET_META_RULES
            )
            findings.extend(lint_support_asset_payload(
                loaded.payload, asset=loaded.envelope.asset,
            ))
            support_loaded.append(loaded)
        findings.extend(meta_findings)

        if custom is not None:
            findings.extend(lint_custom(
                loaded, custom.config.rules,
                scope=custom.scope, report=custom.report,
            ))

        query = _query_for(loaded)
        if query is not None:
            findings.extend(lint_kql(query, kind=kind))
            findings.extend(lint_kql_placeholders(query))
            # L-2: the Python policy rules (KQL101 ``| take`` /
            # ``| limit``) used to fire only under ``--strict``, so a
            # status:production rule with ``| take 100`` shipped through
            # ``contentops lint`` clean. Run them unconditionally so the
            # finding surfaces at PR time. They emit warning severity for
            # every status (``--fail-on-warn`` makes them gating); strict
            # mode still adds the Kusto.Language wrapper on top.
            from contentops.lint.strict_rules import run_python_rules
            findings.extend(run_python_rules(query))
        elif _query_required(loaded):
            # A null / absent query field used to skip every KQL rule:
            # lint passed and only ``plan`` failed, with a schema error.
            findings.append(_missing_query_finding(loaded))

        # Emit a LintedFile for files that produced findings or for
        # KQL-bearing assets (so the "0 findings" line still reports
        # them as inspected).
        if findings or _query_for(loaded) is not None:
            results.append(LintedFile(
                path=loaded.path, asset=loaded.envelope.asset, findings=findings,
            ))

    # Repo-wide support-asset rules (need every envelope: an automation
    # rule's `playbook:` / `analytic:` references resolve against the
    # other kinds, and duplicate `order` is a cross-rule property).
    if support_loaded:
        repo_findings = lint_support_assets_repo(all_loaded)
        by_path = {lf.path: lf for lf in results}
        linted_paths = {la.path for la in support_loaded}
        for path, extra in repo_findings.items():
            if path not in linted_paths:
                continue  # a kind outside --asset
            existing = by_path.get(path)
            if existing is not None:
                existing.findings.extend(extra)
            else:
                asset = next(
                    (la.envelope.asset for la in support_loaded if la.path == path), None,
                )
                lf = LintedFile(path=path, asset=asset, findings=list(extra))
                results.append(lf)
                by_path[path] = lf

    # CUSTOM000 - problems with the custom rules file, including rule
    # paths that no model and no file of that kind knows (typos). The
    # path check needs every loaded envelope, so it runs here.
    if custom is not None:
        config_findings = [
            *custom.config_findings,
            *check_rule_paths(custom.config.rules, all_loaded),
        ]
        if config_findings:
            results.append(LintedFile(
                path=custom.config_path, asset=None, findings=config_findings,
            ))

    # KQLOVERRIDE004 - validate snippet files in overrides/. Snippet
    # files have no Asset kind, so ``LintedFile.asset`` is ``None``
    # for these entries (verified no consumer dispatches on .asset).
    overrides_root = detections_path.parent / "overrides"
    if overrides_root.exists():
        for path, finding in lint_overrides_directory(overrides_root):
            results.append(LintedFile(
                path=path, asset=None,
                findings=[finding],
            ))

    return results


__all__ = ["LintedFile", "lint_assets"]
