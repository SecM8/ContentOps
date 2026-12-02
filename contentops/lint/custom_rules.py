# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0

"""User-defined lint rules read from ``config/lint_custom.yml``.

A deployment lists its own checks in a committed YAML file instead of
writing Python. Each rule names one or more asset kinds and a list of
envelope paths (``any_of``); the rule passes when at least one path
holds a filled value. Typical use: "every Defender custom detection
needs a description in one of these fields".

The file is operator-owned: ``public-sync.yml`` strips real
``config/*.yml`` files from the public mirror; only
``config/lint_custom.yml.example`` ships.

Behaviour, in short (full reference: ``docs/reference/custom-lint-rules.md``):

* ``severity`` is ``error`` (fails ``contentops lint``), ``warning`` or
  ``info`` (reported, the run continues).
* ``scope: changed`` (the default) enforces a rule on the detections a
  person changed (``lint --changed-since REF`` / ``--changed``);
  ``scope: all`` enforces it on every file. Where a rule is not
  enforced it still reports, as ``info`` marked "not enforced here",
  so a full lint shows everything (see ``contentops.lint.scope``).
* ``bot_branches`` (old name ``skip_branches``) lists the branch
  prefixes of the pull requests the pipeline opens itself (drift,
  collect, emergency-disable, lock by default): custom rules never fail
  those, and they get the full lint.
* Problems with the file itself are reported as ``CUSTOM000`` (error),
  on every run, so a broken file never switches checks off silently.
  That includes a path that is neither a field of the kind's payload
  model nor used by any file of that kind under the lint path, which
  is how a typo such as ``payload.descriptionText`` is caught.
"""

from __future__ import annotations

import collections.abc
import difflib
import re
import types
import typing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator

import yaml
from pydantic import BaseModel

from contentops.core.asset import NON_DETECTION_ASSETS, Asset
from contentops.core.handler import LoadedAsset
from contentops.lint.kql import LintFinding
from contentops.lint.metadata_rules import _is_template_placeholder
from contentops.lint.scope import LintScope, branch_matches

DEFAULT_CUSTOM_RULES_PATH = Path("config") / "lint_custom.yml"

# Branch prefixes of the pull requests the pipeline opens itself. Their
# content comes from the tenant (drift, collect) or is an urgent status
# flip (emergency-disable, lock), so a content rule must not turn them red.
DEFAULT_BOT_BRANCHES: tuple[str, ...] = (
    "drift/", "collect/", "emergency-disable/", "lock/",
)
# Old name, kept so existing imports keep working.
DEFAULT_SKIP_BRANCHES = DEFAULT_BOT_BRANCHES
NOT_ENFORCED_SUFFIX = " (not enforced here)"

CONFIG_RULE_ID = "CUSTOM000"
RULE_ID_PREFIX = "CUSTOM-"
# A rule id is a name: it appears in log lines, annotations and tables,
# so it holds no spaces, line breaks or markup characters.
_RULE_ID_PATTERN = re.compile(r"CUSTOM-[A-Za-z0-9_.-]+")
SEVERITIES: tuple[str, ...] = ("error", "warning", "info")
SCOPES: tuple[str, ...] = ("changed", "all")
_PATH_ROOTS: tuple[str, ...] = ("payload", "metadata")
_TOP_LEVEL_KEYS = frozenset({"schema_version", "bot_branches", "skip_branches", "rules", "builtin"})
_RULE_KEYS = frozenset({"id", "kinds", "any_of", "severity", "scope", "min_length", "message"})


@dataclass(frozen=True)
class CustomRule:
    id: str
    kinds: tuple[Asset, ...]
    any_of: tuple[str, ...]
    severity: str = "error"
    scope: str = "changed"
    min_length: int | None = None
    message: str | None = None


@dataclass(frozen=True)
class CustomRulesConfig:
    rules: tuple[CustomRule, ...] = ()
    bot_branches: tuple[str, ...] = DEFAULT_BOT_BRANCHES
    # Built-in warning / info rule id -> severity for this deployment.
    builtin: dict[str, str] = field(default_factory=dict)

    @property
    def skip_branches(self) -> tuple[str, ...]:
        """Old name of ``bot_branches``."""
        return self.bot_branches


@dataclass(frozen=True)
class CustomLintRun:
    """Everything ``lint_assets`` needs to apply the custom rules once.

    ``scope`` is the run's ``LintScope`` (``None`` when the caller has
    none: then ``scope: all`` rules are enforced and ``scope: changed``
    rules only inform). ``report`` returns every finding at its own
    severity and the CLI keeps them out of the exit code."""

    config: CustomRulesConfig
    config_path: Path
    config_findings: tuple[LintFinding, ...] = ()
    scope: LintScope | None = None
    report: bool = False


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that refuses a mapping key given twice. Plain YAML
    keeps the last one, so a second ``rules:`` block pasted into the
    file would drop the first block's rules without a word."""

    def __init__(self, stream: Any) -> None:
        super().__init__(stream)
        self.unique_checked: set[int] = set()


def _check_unique_keys(
    loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool, checked: set[int],
) -> None:
    """Raise on a key given twice in ``node`` or in a mapping it merges
    (``<<:``): SafeLoader flattens a merge source without constructing
    it, so its keys are checked here. A key that overrides a merged one
    is how merges work and stays allowed.

    ``checked`` lives as long as the loader: flattening rewrites a node
    in place (inherited keys next to the overriding ones), so a node is
    checked once, the first time it is met, before any flattening."""
    if id(node) in checked:
        return
    checked.add(id(node))
    seen: set[Any] = set()
    merged = False
    for key_node, value_node in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            if merged:  # several sources go in one `<<:` list
                raise yaml.constructor.ConstructorError(
                    None, None, "key '<<' appears more than once", key_node.start_mark,
                )
            merged = True
            sources = value_node.value if isinstance(value_node, yaml.SequenceNode) else [value_node]
            for source in sources:
                if isinstance(source, yaml.MappingNode):
                    _check_unique_keys(loader, source, deep, checked)
            continue
        key = loader.construct_object(key_node, deep=deep)
        try:
            duplicate = key in seen
        except TypeError:
            continue  # unhashable: construct_mapping reports it
        if duplicate:
            raise yaml.constructor.ConstructorError(
                None, None, f"key {key!r} appears more than once", key_node.start_mark,
            )
        seen.add(key)


def _construct_unique_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False):
    _check_unique_keys(loader, node, deep, loader.unique_checked)
    return loader.construct_mapping(node, deep=deep)


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping,
)


def _load_unique(text: str) -> Any:
    """``yaml.safe_load`` that refuses a repeated key."""
    loader = _UniqueKeyLoader(text)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def is_not_enforced(finding: LintFinding) -> bool:
    """True for a custom finding reported as "(not enforced here)": it
    informs and never fails a run, whatever ``--severity`` is."""
    return finding.rule_id.startswith(RULE_ID_PREFIX) and finding.message.endswith(
        NOT_ENFORCED_SUFFIX,
    )


def _config_error(message: str, line: int | None = None) -> LintFinding:
    return LintFinding(
        rule_id=CONFIG_RULE_ID, severity="error",
        message=f"lint_custom: {message}", line=line,
    )


def _rule_problems(raw: Any, index: int) -> tuple[CustomRule | None, list[str]]:
    """Validate one ``rules[]`` entry. Returns the rule (None if invalid)
    and the problems found."""
    if not isinstance(raw, dict):
        return None, [f"rules[{index}] is not a mapping"]

    rule_id = raw.get("id")
    if isinstance(rule_id, str):
        shown = rule_id if _RULE_ID_PATTERN.fullmatch(rule_id) else repr(rule_id)
        label = f"rules[{index}] ({shown})"
    else:
        label = f"rules[{index}]"
    problems: list[str] = []

    for key in sorted(set(raw) - _RULE_KEYS, key=str):
        problems.append(f"{label}: unknown key {key!r} (expected one of {', '.join(sorted(_RULE_KEYS))})")

    if not isinstance(rule_id, str) or not rule_id.strip():
        problems.append(f"{label}: id is required")
    elif not rule_id.startswith(RULE_ID_PREFIX) or rule_id == RULE_ID_PREFIX:
        problems.append(f"{label}: id must start with {RULE_ID_PREFIX!r} (got {rule_id!r})")
    elif not _RULE_ID_PATTERN.fullmatch(rule_id):
        problems.append(
            f"{label}: id may hold only letters, digits, '-', '_' and '.' after "
            f"{RULE_ID_PREFIX!r} (got {rule_id!r})"
        )

    kinds: list[Asset] = []
    raw_kinds = raw.get("kinds")
    if not isinstance(raw_kinds, list) or not raw_kinds:
        problems.append(f"{label}: kinds must be a non-empty list of asset kinds")
    else:
        valid = {a.value for a in Asset}
        for k in raw_kinds:
            if isinstance(k, str) and k in valid:
                kinds.append(Asset(k))
            else:
                problems.append(
                    f"{label}: unknown kind {k!r} (expected one of {', '.join(sorted(valid))})"
                )

    raw_any_of = raw.get("any_of")
    if not isinstance(raw_any_of, list) or not raw_any_of or not all(isinstance(p, str) for p in raw_any_of):
        problems.append(f"{label}: any_of must be a non-empty list of field paths")
        raw_any_of = []
    for path in raw_any_of:
        parts = path.split(".")
        if len(parts) < 2 or parts[0] not in _PATH_ROOTS or not all(parts):
            problems.append(
                f"{label}: path {path!r} must start with 'payload.' or 'metadata.'"
            )

    severity = raw.get("severity", "error")
    if severity not in SEVERITIES:
        problems.append(f"{label}: severity must be one of {', '.join(SEVERITIES)} (got {severity!r})")

    scope = raw.get("scope", "changed")
    if scope not in SCOPES:
        problems.append(f"{label}: scope must be one of {', '.join(SCOPES)} (got {scope!r})")

    min_length = raw.get("min_length")
    if min_length is not None and (
        isinstance(min_length, bool) or not isinstance(min_length, int) or min_length < 1
    ):
        problems.append(f"{label}: min_length must be a positive whole number (got {min_length!r})")

    message = raw.get("message")
    if message is not None and not isinstance(message, str):
        problems.append(f"{label}: message must be text")

    if problems:
        return None, problems
    return CustomRule(
        id=rule_id, kinds=tuple(kinds), any_of=tuple(raw_any_of),
        severity=severity, scope=scope, min_length=min_length,
        message=message.strip() if isinstance(message, str) and message.strip() else None,
    ), []


def _builtin_overrides(raw: Any) -> tuple[dict[str, str], list[str]]:
    """Validate ``builtin:``: only built-in rules whose catalog severity
    is warning or info, set to error, warning or info."""
    if raw is None:
        return {}, []
    if not isinstance(raw, dict):
        return {}, ["builtin must be a mapping of built-in rule id to severity"]
    from contentops.catalog.inspect import _RULE_REGISTRY
    catalog = {rule_id: severity for rule_id, severity, _module in _RULE_REGISTRY}
    overrides: dict[str, str] = {}
    problems: list[str] = []
    for rule_id, level in raw.items():
        if not isinstance(rule_id, str):
            problems.append(f"builtin: {rule_id!r} is not a rule id")
        elif rule_id.startswith(RULE_ID_PREFIX):
            problems.append(
                f"builtin: {rule_id} is a custom rule; set its severity in its own entry"
            )
        elif rule_id not in catalog:
            problems.append(f"builtin: unknown built-in rule {rule_id!r}")
        elif catalog[rule_id] == "error":
            problems.append(
                f"builtin: {rule_id} is an error rule; its severity cannot be changed"
            )
        elif level not in SEVERITIES:
            shown = ("off" if level is False else "on") if isinstance(level, bool) else repr(level)
            problems.append(
                f"builtin: {rule_id}: severity must be one of {', '.join(SEVERITIES)} "
                f"(got {shown}; there is no 'off', use info)"
            )
        else:
            overrides[rule_id] = level
    return overrides, problems


def apply_builtin_overrides(
    findings: list[LintFinding], overrides: dict[str, str], source: str,
) -> list[LintFinding]:
    """Findings with this deployment's severity for built-in rules.

    A finding emitted as ``error`` is never changed (e.g. META002-005
    escalated by ``policy.scaffoldStrict``)."""
    if not overrides:
        return findings
    out = []
    for finding in findings:
        level = overrides.get(finding.rule_id)
        if level is None or finding.severity == "error" or level == finding.severity:
            out.append(finding)
        else:
            out.append(LintFinding(
                rule_id=finding.rule_id, severity=level, line=finding.line,
                message=f"{finding.message} [severity set in {source}]",
            ))
    return out


def load_custom_rules(path: Path) -> tuple[CustomRulesConfig, list[LintFinding]]:
    """Read the rules file. A missing file means no custom rules and no
    findings. Every problem is one ``CUSTOM000`` finding; valid rules are
    still returned."""
    if not path.exists():
        return CustomRulesConfig(), []
    try:
        data = _load_unique(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line = mark.line + 1 if mark is not None else None
        detail = getattr(exc, "problem", None) or exc
        return CustomRulesConfig(), [_config_error(f"{path} does not parse: {detail}", line)]
    except (OSError, UnicodeDecodeError) as exc:
        return CustomRulesConfig(), [_config_error(f"{path} cannot be read: {exc}")]

    if data is None:
        return CustomRulesConfig(), []
    if not isinstance(data, dict):
        return CustomRulesConfig(), [_config_error(f"{path}: the top level must be a mapping")]

    findings: list[LintFinding] = []
    for key in sorted(set(data) - _TOP_LEVEL_KEYS, key=str):
        findings.append(_config_error(
            f"unknown top-level key {key!r} (expected one of {', '.join(sorted(_TOP_LEVEL_KEYS))})"
        ))

    version = data.get("schema_version", 1)
    if type(version) is not int or version != 1:  # not True, 1.0 or "1"
        findings.append(_config_error(f"schema_version must be 1 (got {version!r})"))

    bot_branches = DEFAULT_BOT_BRANCHES
    branch_key = "bot_branches" if "bot_branches" in data else "skip_branches"
    if "bot_branches" in data and "skip_branches" in data:
        findings.append(_config_error(
            "use bot_branches (skip_branches is its old name), not both"
        ))
    elif branch_key in data:
        raw_branches = data[branch_key]
        if isinstance(raw_branches, list) and all(
            isinstance(b, str) and b.strip() for b in raw_branches
        ):
            bot_branches = tuple(b.strip() for b in raw_branches)
        else:
            findings.append(_config_error(f"{branch_key} must be a list of branch prefixes"))

    raw_rules = data.get("rules", [])
    if raw_rules is None:
        raw_rules = []
    if not isinstance(raw_rules, list):
        findings.append(_config_error("rules must be a list"))
        raw_rules = []

    rules: list[CustomRule] = []
    seen: set[str] = set()
    for index, raw in enumerate(raw_rules):
        rule, problems = _rule_problems(raw, index)
        findings.extend(_config_error(p) for p in problems)
        if rule is None:
            continue
        if rule.id in seen:
            findings.append(_config_error(f"rules[{index}]: duplicate id {rule.id!r}"))
            continue
        seen.add(rule.id)
        rules.append(rule)

    builtin, builtin_problems = _builtin_overrides(data.get("builtin"))
    findings.extend(_config_error(p) for p in builtin_problems)

    return CustomRulesConfig(
        rules=tuple(rules), bot_branches=bot_branches, builtin=builtin,
    ), findings


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


def branch_is_skipped(branch: str | None, prefixes: Iterable[str]) -> bool:
    """Old name of ``contentops.lint.scope.branch_matches``."""
    return branch_matches(branch, prefixes)


def is_filled(value: Any, min_length: int | None = None) -> bool:
    """True when ``value`` counts as filled in.

    Empty, whitespace-only and ``TODO`` scaffold text count as empty, as
    do ``None`` and empty lists / mappings. Numbers and booleans count as
    filled. ``min_length`` applies to text only."""
    if value is None:
        return False
    if isinstance(value, str):
        text = value.strip()
        if not text or _is_template_placeholder(text):
            return False
        return min_length is None or len(text) >= min_length
    if isinstance(value, (list, tuple, dict)):
        return len(value) > 0
    return True


def _document(loaded: LoadedAsset) -> dict[str, Any]:
    """The envelope as written, for custom checks. Discovery replaces a
    playbook's ``definitionFile`` with the inlined ``definition``; the
    authored field is put back (next to ``definition``) so a rule can
    require either."""
    if loaded.raw is not None:
        payload = loaded.raw.get("payload")
        if loaded.sidecars and isinstance(payload, dict) and "definitionFile" not in payload:
            return {**loaded.raw, "payload": {**payload, "definitionFile": loaded.sidecars[0].name}}
        return loaded.raw
    metadata = loaded.envelope.metadata
    return {
        "payload": loaded.payload,
        "metadata": metadata.model_dump() if metadata is not None else None,
    }


def resolve_path(document: dict[str, Any], dotted: str) -> Any:
    cur: Any = document
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _enforced(rule: CustomRule, loaded: LoadedAsset, scope: LintScope | None) -> bool:
    """Whether a failing ``rule`` keeps its severity on ``loaded``.

    Never on the pipeline's own pull requests. ``scope: all`` rules
    everywhere else; ``scope: changed`` rules only on the detections a
    person changed (so never without a base ref)."""
    if scope is None:
        return rule.scope == "all"
    if scope.bot_branch:
        return False
    if rule.scope == "all":
        return True
    return scope.file_changed(loaded.path, loaded.sidecars)


def _message(rule: CustomRule) -> str:
    fields = ", ".join(rule.any_of)
    if rule.message:
        text = f"{rule.message} (checked: {fields})"
    elif len(rule.any_of) == 1:
        text = f"{fields} is not filled."
    else:
        text = f"None of these fields is filled: {fields}."
    if rule.min_length:
        text += f" Text shorter than {rule.min_length} characters counts as empty."
    return text


def lint_custom(
    loaded: LoadedAsset,
    rules: Iterable[CustomRule],
    *,
    scope: LintScope | None = None,
    report: bool = False,
) -> Iterator[LintFinding]:
    """Yield one finding per custom rule that applies to ``loaded`` and
    fails: at the rule's severity where it is enforced (and always in
    ``report`` mode), otherwise as ``info`` marked "not enforced here"."""
    kind = loaded.envelope.asset
    document: dict[str, Any] | None = None
    for rule in rules:
        if kind not in rule.kinds:
            continue
        if document is None:
            document = _document(loaded)
        if any(is_filled(resolve_path(document, p), rule.min_length) for p in rule.any_of):
            continue
        message = _message(rule)
        if report or _enforced(rule, loaded, scope):
            yield LintFinding(rule_id=rule.id, severity=rule.severity, message=message)
        else:
            yield LintFinding(
                rule_id=rule.id, severity="info", message=message + NOT_ENFORCED_SUFFIX,
            )


# ---------------------------------------------------------------------------
# Path check (typos) against the models and the files under the lint path
# ---------------------------------------------------------------------------


def _payload_models(kind: Asset) -> tuple[type[BaseModel], ...]:
    from contentops.models import _SENTINEL_KIND_TO_MODEL, DefenderPayload
    if kind is Asset.DEFENDER_CUSTOM_DETECTION:
        return (DefenderPayload,)
    if kind is Asset.SENTINEL_ANALYTIC:
        return tuple(_SENTINEL_KIND_TO_MODEL.values())
    return ()


def _metadata_model(kind: Asset) -> type[BaseModel]:
    from contentops.core.metadata import RuleMetadata, SupportAssetMetadata
    return SupportAssetMetadata if kind in NON_DETECTION_ASSETS else RuleMetadata


def _member_types(annotation: Any) -> Iterator[Any]:
    """Unwrap ``Optional`` / ``Union`` / ``Annotated`` to the member types."""
    origin = typing.get_origin(annotation)
    if origin is typing.Annotated:
        yield from _member_types(typing.get_args(annotation)[0])
    elif origin is typing.Union or origin is types.UnionType:
        for arg in typing.get_args(annotation):
            yield from _member_types(arg)
    else:
        yield annotation


def _is_model(tp: Any) -> bool:
    return isinstance(tp, type) and issubclass(tp, BaseModel)


def _is_open_mapping(tp: Any) -> bool:
    """A free-form mapping (``dict[...]``, ``Any``): any sub-path is accepted."""
    if tp is Any:
        return True
    origin = typing.get_origin(tp) or tp
    return isinstance(origin, type) and issubclass(origin, collections.abc.Mapping)


def _model_field(model: type[BaseModel], name: str):
    for field_name, info in model.model_fields.items():
        if name == field_name or name == info.alias:
            return info
    return None


def _model_has_path(model: type[BaseModel], parts: list[str]) -> bool:
    info = _model_field(model, parts[0])
    if info is None:
        return False
    rest = parts[1:]
    if not rest:
        return True
    for tp in _member_types(info.annotation):
        if _is_open_mapping(tp):
            return True
        if _is_model(tp) and _model_has_path(tp, rest):
            return True
    return False


def _model_paths(model: type[BaseModel], prefix: str, depth: int = 0) -> set[str]:
    """Every dotted field path of ``model`` (for suggestions)."""
    paths: set[str] = set()
    if depth > 6:
        return paths
    for name, info in model.model_fields.items():
        path = f"{prefix}.{info.alias or name}"
        paths.add(path)
        for tp in _member_types(info.annotation):
            if _is_model(tp):
                paths |= _model_paths(tp, path, depth + 1)
    return paths


def _document_paths(value: Any, prefix: str, out: set[str]) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(key, str):
                path = f"{prefix}.{key}"
                out.add(path)
                _document_paths(child, path, out)


def check_rule_paths(
    rules: Iterable[CustomRule], loaded_assets: Iterable[LoadedAsset],
) -> list[LintFinding]:
    """``CUSTOM000`` for every rule path that is a field of neither the
    kind's model nor any file of that kind under the lint path."""
    rules = tuple(rules)
    if not rules:
        return []

    observed: dict[Asset, set[str]] = collections.defaultdict(set)
    for loaded in loaded_assets:
        document = _document(loaded)
        for root in _PATH_ROOTS:
            _document_paths(document.get(root), root, observed[loaded.envelope.asset])

    findings: list[LintFinding] = []
    for rule in rules:
        for kind in rule.kinds:
            for path in rule.any_of:
                root, *rest = path.split(".")
                if root == "payload":
                    models = _payload_models(kind)
                    if not models:
                        continue  # no payload model for this kind: not checked
                else:
                    models = (_metadata_model(kind),)
                if path in observed[kind] or any(_model_has_path(m, rest) for m in models):
                    continue
                candidates = set(observed[kind])
                for model in models:
                    candidates |= _model_paths(model, root)
                close = difflib.get_close_matches(path, sorted(candidates), n=1, cutoff=0.75)
                hint = f" Did you mean {close[0]!r}?" if close else ""
                findings.append(_config_error(
                    f"rule {rule.id}: {path!r} is not a field of {kind.value} "
                    f"(not in its model and not used by any {kind.value} file).{hint}"
                ))
    return findings


__all__ = [
    "CONFIG_RULE_ID",
    "CustomLintRun",
    "CustomRule",
    "CustomRulesConfig",
    "DEFAULT_CUSTOM_RULES_PATH",
    "DEFAULT_BOT_BRANCHES",
    "DEFAULT_SKIP_BRANCHES",
    "NOT_ENFORCED_SUFFIX",
    "is_not_enforced",
    "RULE_ID_PREFIX",
    "apply_builtin_overrides",
    "branch_is_skipped",
    "check_rule_paths",
    "is_filled",
    "lint_custom",
    "load_custom_rules",
    "resolve_path",
]
