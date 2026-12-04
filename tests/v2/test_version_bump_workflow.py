# SPDX-FileCopyrightText: 2026 KustoKing / SecM8
# SPDX-License-Identifier: Apache-2.0

"""The version-bump bot (``.github/workflows/version-bump.yml``).

On a pull request that changes detections, the bot runs
``contentops version-bump`` and pushes the result to the PR branch, so
authors who do not run ``contentops`` themselves never bump by hand. These
tests pin the guards that keep it safe: same-repository branches only, a
switch to turn it off, minimal permissions, the tool taken from the base
branch (the PR's own code never runs with the write token), a signed-off
commit, and the token fallback the auto-pr action uses.
"""

from __future__ import annotations

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "version-bump.yml"
VALIDATE = REPO_ROOT / ".github" / "workflows" / "validate.yml"


def _doc(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _on(doc: dict) -> dict:
    # PyYAML reads the bare key `on` as the boolean True.
    return doc.get("on") or doc.get(True)


def _job() -> dict:
    return _doc(WORKFLOW)["jobs"]["bump"]


def _steps_text() -> str:
    return "\n".join(yaml.safe_dump(step, sort_keys=False) for step in _job()["steps"])


def test_it_runs_on_pull_requests_that_change_detections() -> None:
    # pull_request_target: the job definition comes from the base branch,
    # so a pull request cannot change what runs with the write token.
    on = _on(_doc(WORKFLOW))
    assert "pull_request" not in on
    trigger = on["pull_request_target"]
    assert {"opened", "synchronize", "reopened"} <= set(trigger["types"])
    assert trigger["paths"] == ["detections/**"]


def test_it_runs_only_on_branches_of_this_repository_and_can_be_switched_off() -> None:
    condition = " ".join(str(_job()["if"]).split())
    assert "github.event.pull_request.head.repo.full_name == github.repository" in condition
    assert "vars.CONTENTOPS_AUTO_VERSION_BUMP != 'false'" in condition


def test_it_asks_only_for_the_permissions_it_needs() -> None:
    doc = _doc(WORKFLOW)
    permissions = _job().get("permissions", doc.get("permissions"))
    assert permissions == {"contents": "write", "pull-requests": "write"}


def test_the_tool_comes_from_the_base_branch_not_the_pull_request() -> None:
    # For pull_request_target, github.sha is the latest commit of the base
    # branch: the commit this workflow definition itself comes from. The
    # event's pull_request.base.sha is not: seen in a deployment, a pull
    # request opened before the bot existed carried a base.sha from before
    # the bot, so the tool checkout had no scripts/version_bump_bot.py.
    steps = _job()["steps"]
    checkouts = [s for s in steps if str(s.get("uses", "")).startswith("actions/checkout@")]
    tool = [s for s in checkouts if str(s.get("with", {}).get("ref", "")).strip() == "${{ github.sha }}"]
    pr = [s for s in checkouts if "github.head_ref" in str(s.get("with", {}).get("ref", ""))]
    assert tool and pr, checkouts
    assert "${{ github.event.pull_request.base.sha }}" not in WORKFLOW.read_text(encoding="utf-8")
    tool_path = tool[0]["with"]["path"]
    installs = [s["run"] for s in steps if "pip install" in str(s.get("run", ""))]
    assert installs and all(tool_path in run for run in installs), installs
    assert tool[0]["with"].get("persist-credentials") is False


def test_the_commit_is_signed_off_and_pushed_with_the_token_fallback() -> None:
    text = _steps_text()
    assert "git commit" in text and "--signoff" in text
    pr_checkout = next(
        s for s in _job()["steps"]
        if "github.head_ref" in str(s.get("with", {}).get("ref", ""))
    )
    assert "secrets.AUTO_PR_TOKEN || github.token" in pr_checkout["with"]["token"]


def test_one_comment_in_plain_words_and_no_tool_branding() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "<!-- contentops-version-bump -->" in text  # one comment, updated in place
    assert "Sync Changes" in text and "git pull" in text
    assert "claude" not in text.lower()


def test_only_the_bots_own_comment_is_updated() -> None:
    # A person quoting the bot's comment copies the marker too; the bot's
    # token may edit their comment, so the lookup must match the bot's own
    # comment only, and one that starts with the marker (a quote does not).
    lookup = str(_step("Tell the author").get("run", ""))
    assert '.user.login == "github-actions[bot]"' in lookup
    assert 'startswith("<!-- contentops-version-bump -->")' in lookup
    assert 'contains("<!-- contentops-version-bump -->")' not in lookup


def test_validate_tells_authors_when_the_bot_bumps() -> None:
    steps = _doc(VALIDATE)["jobs"]
    step = next(
        s for job in steps.values() for s in job.get("steps", [])
        if s.get("name") == "version-bump check"
    )
    flag = " ".join(str(step.get("env", {}).get("CONTENTOPS_VERSION_BUMP_BOT", "")).split())
    assert "vars.CONTENTOPS_AUTO_VERSION_BUMP != 'false'" in flag
    assert "github.event.pull_request.head.repo.full_name == github.repository" in flag


def _step(name_part: str) -> dict:
    return next(s for s in _job()["steps"] if name_part in str(s.get("name", "")))


def test_runs_queue_instead_of_cancelling_each_other() -> None:
    # With AUTO_PR_TOKEN the bot's own push starts a run; cancelling the
    # first one would lose the author's comment.
    assert _doc(WORKFLOW)["concurrency"]["cancel-in-progress"] is False


def test_the_bump_runs_the_trusted_bot_script_not_the_cli() -> None:
    run = str(_step("Bump").get("run", ""))
    assert "python -I" in run and "tool/scripts/version_bump_bot.py" in run
    assert "contentops version-bump" not in run  # the CLI loads .env from the PR
    assert "python -I -c" not in WORKFLOW.read_text(encoding="utf-8")


def test_the_pull_request_checkout_keeps_no_credentials() -> None:
    pr = next(
        s for s in _job()["steps"]
        if "github.head_ref" in str(s.get("with", {}).get("ref", ""))
    )
    assert pr["with"].get("persist-credentials") is False
    push = str(_step("Commit and push").get("run", ""))
    assert "extraheader" in push


def test_a_failed_push_fails_unless_the_branch_just_moved() -> None:
    push = str(_step("Commit and push").get("run", ""))
    assert "non-fast-forward" in push and "fetch first" in push and "stale info" in push
    assert "exit 1" in push


def test_the_push_never_brings_back_commits_the_author_removed() -> None:
    # The author force-pushes a reset while the bot bumps: the bot's commit
    # sits on the old tip, which is still a fast-forward from the reset one,
    # so a plain push would restore the removed commits. The push only goes
    # through while the branch is still at the tip the bot checked out.
    push = str(_step("Commit and push").get("run", ""))
    assert 'checked_out="$(git rev-parse HEAD)"' in push
    assert push.index('checked_out="$(git rev-parse HEAD)"') < push.index("git commit")
    assert '--force-with-lease="refs/heads/$HEAD_REF:$checked_out"' in push
    assert '"HEAD:refs/heads/$HEAD_REF"' in push


def test_the_comment_asks_for_the_file_in_place_of_a_link() -> None:
    # A linked detection or sidecar is never followed; the author has to
    # put the file itself there, and the comment says so.
    comment = _step("Tell the author")
    assert "steps.bump.outputs.linked != '0'" in str(comment.get("if", ""))
    assert ".linked" in str(comment.get("run", ""))


def test_the_comment_names_the_button_that_runs_the_checks() -> None:
    # Tested in a deployment: the bot's commit gets runs waiting for
    # approval, and the pull request's merge box shows "Approve workflows to
    # run"; one click runs them all on that commit. Closing and reopening
    # also works, but leaves the waiting runs behind as failed.
    comment = str(_step("Tell the author").get("run", ""))
    assert "**Approve workflows to run**" in comment
    assert "closes and reopens" not in comment
