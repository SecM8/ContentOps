# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0

"""The gitleaks pre-commit hook scans the staged changes.

The hook's own entry holds the gitleaks subcommand and ``--staged``
(v8.30: ``gitleaks git --pre-commit --redact --staged --verbose``), and
pre-commit appends ``args`` to it. A subcommand in ``args`` (the old
``protect``) is then read as the path of the repository to scan: gitleaks
scans nothing, finds no leak and passes every commit. Dependabot bumps
``rev`` only, so ``args`` must hold options only.
"""

from __future__ import annotations

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]


def _gitleaks_hooks() -> list[dict]:
    config = yaml.safe_load((REPO_ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8"))
    return [
        hook
        for repo in config["repos"]
        if "gitleaks" in str(repo.get("repo", ""))
        for hook in repo.get("hooks", [])
        if hook.get("id") == "gitleaks"
    ]


def test_the_gitleaks_hook_is_configured() -> None:
    assert _gitleaks_hooks(), ".pre-commit-config.yaml has no gitleaks hook"


def test_gitleaks_hook_args_hold_options_only() -> None:
    for hook in _gitleaks_hooks():
        args = hook.get("args", [])
        assert all(str(a).startswith("-") for a in args), (
            f"gitleaks hook args {args}: the hook entry already names the subcommand"
        )
        assert "--config=.gitleaks.toml" in args, args
