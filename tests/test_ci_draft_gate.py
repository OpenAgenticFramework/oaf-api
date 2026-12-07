# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Draft pull requests: required jobs fail at once, the others skip, and ready starts the run.

A skipped job counts as passing for a required check, so a required job must FAIL on a draft rather
than skip. Branch protection is not readable from a workflow, so the required contexts are named
here; keep them in step with the branch rule. Read as text, so layout stays out of the question.
"""

import re
from pathlib import Path

import pytest

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"
REQUIRED = {"test", "image", "guard", "db-tests", "openapi", "isolation"}
# ci.yml is the light `Validate Repository Files`, required, and worth its seconds on a draft.
# merge-result.yml has its own shape and its own test below.
# cla-auto-sign.yml is light too, and is one of 13 identical copies across the organisation
# (OpenAgenticFramework#711): its one `pull_request` job is a seconds-long stdlib self-test
# that runs only when the CLA files change, and its pull request check runs on
# `pull_request_target`, which this draft rule does not cover. A CLA status is wanted on a draft.
LIGHT = {"ci.yml", "merge-result.yml", "cla-auto-sign.yml"}
NOT_DRAFT = "!(github.event_name == 'pull_request' && github.event.pull_request.draft)"
# Steps that must keep running whatever happened before them: one asserts a publishing rule and
# cannot fire on a pull request; one only prints the job's memory peak, and another test requires
# its condition to be exactly `always()`.
EXEMPT_STEPS = {"only a tag or main may publish", "memory high-water mark"}
TYPES = {"opened", "synchronize", "reopened", "ready_for_review", "converted_to_draft"}
GATE = "(github.event_name != 'pull_request' || !github.event.pull_request.draft)"
FAIL_IF = "if: ${{ github.event_name == 'pull_request' && github.event.pull_request.draft }}"
# What a required job's own `if:` may be: nothing, `always()`, or `!cancelled()` with skips that
# need `changes` to have said `true`. `changes` is skipped on a draft, so it says nothing and the
# job runs -- and fails in its first step.
REQUIRED_IF = re.compile(
    r"if: \$\{\{ (always\(\)|!cancelled\(\)"
    r"( && \(github\.event_name != 'pull_request' \|\| needs\.changes\.outputs\.\w+ != 'true'\))+"
    r") \}\}"
)


def pr_workflows() -> dict[str, str]:
    return {
        p.name: text
        for p in sorted(WORKFLOWS.glob("*.y*ml"))
        if p.name not in LIGHT and re.search(r"^  pull_request:", text := p.read_text(), re.M)
    }


def jobs(text: str) -> dict[str, str]:
    body = text[text.index("\njobs:\n") + len("\njobs:\n") :]
    named = re.compile(r"  ([A-Za-z0-9_-]+):")
    parts = re.split(r"(?m)^(?=  [A-Za-z0-9_-]+:\s*$)", body)
    return {m[1]: p for p in parts if (m := named.match(p))}


def name_of(jid: str, block: str) -> str:
    m = re.search(r"^    name:\s*(.+?)\s*$", block, re.M)
    return m[1].strip("'\"") if m else jid


def ifs_of(block: str) -> list[str]:
    return [line.strip() for line in block.splitlines() if line.startswith("    if:")]


def first_step(block: str) -> str:
    steps = block[block.index("\n    steps:\n") + len("\n    steps:\n") :]
    out: list[str] = []
    for line in steps.splitlines():
        if line.strip().startswith("#"):
            continue
        if line.startswith("      - ") and out:
            break
        out.append(line.strip())
    return "\n".join(out)


def late_steps(block: str) -> list[tuple[str, str]]:
    """(name, condition) of every step that can run after a failed one."""
    out, name, lines = [], "", block.splitlines()
    for i, line in enumerate(lines):
        if line.startswith("      - "):
            name = line.strip()[2:].removeprefix("name:").strip()
        m = re.match(r"^(\s{6,})(?:- )?if:\s*(.*)$", line)
        if not m:
            continue
        cond = m[2]
        if cond in (">", ">-", "|", "|-"):
            more = []
            for following in lines[i + 1 :]:
                if len(following) - len(following.lstrip()) <= len(m[1]):
                    break
                more.append(following.strip())
            cond = " ".join(more)
        if any(k in cond for k in ("always()", "cancelled()", "failure()")):
            out.append((name, cond))
    return out


def faults(workflows: dict[str, str]) -> list[str]:
    bad, seen = [], set()
    for f, text in workflows.items():
        m = re.search(
            r"^  pull_request:\n(?:    .*\n|\s*#.*\n)*?    types: \[([^\]]*)\]", text, re.M
        )
        lack = TYPES - ({t.strip() for t in m[1].split(",")} if m else set())
        if lack:
            bad.append(f"{f}: pull_request types lack {sorted(lack)}")
        for jid, block in jobs(text).items():
            name, ifs = name_of(jid, block), ifs_of(block)
            if len(ifs) > 1:
                bad.append(f"{f}:{jid}: more than one job-level if")
            job_if = " ".join(ifs)
            if name not in REQUIRED:
                # The gate must be ANDed onto the whole condition, so a `||` cannot reopen it.
                bare = job_if.removeprefix("if: ${{ ").removesuffix(" }}")
                if bare != GATE and not bare.endswith(") && " + GATE):
                    bad.append(f"{f}:{jid}: runs on a draft")
                continue
            seen.add(name)
            step = first_step(block)
            if FAIL_IF not in step or "exit 1" not in step:
                bad.append(f"{f}:{jid}: required, must fail first on a draft")
            if f"{name} runs when it is marked ready" not in step:
                bad.append(f"{f}:{jid}: the message does not name the check")
            if job_if and not REQUIRED_IF.fullmatch(job_if):
                bad.append(f"{f}:{jid}: required, and its if could skip it on a draft")
            for step_name, cond in late_steps(block):
                ended = cond.endswith(" && " + NOT_DRAFT + " }}") and "||" not in cond
                if step_name not in EXEMPT_STEPS and not ended:
                    bad.append(f"{f}:{jid}: step {step_name!r} runs after the draft failure")
    if REQUIRED - seen:
        bad.append(f"required checks with no job: {sorted(REQUIRED - seen)}")
    return bad


def test_a_draft_fails_the_required_jobs_and_skips_the_rest() -> None:
    assert set(pr_workflows()) == {"image.yml", "licences.yml", "openapi.yml", "test.yml"}
    assert faults(pr_workflows()) == []


@pytest.mark.parametrize(
    ("f", "old", "new", "fault"),
    [
        ("test.yml", ", converted_to_draft ]", " ]", "types lack ['converted_to_draft']"),
        ("image.yml", "ready_for_review, ", "", "types lack ['ready_for_review']"),
        ("openapi.yml", FAIL_IF, "if: ${{ false }}", "must fail first on a draft"),
        ("test.yml", "          exit 1\n", "          exit 0\n", "must fail first on a draft"),
        ("image.yml", "draft. image runs", "draft. test runs", "does not name the check"),
        ("licences.yml", f"    if: ${{{{ {GATE} }}}}\n", "", "licences: runs on a draft"),
        ("test.yml", f" && {GATE} }}}}", " }}", "db-shard: runs on a draft"),
        ("test.yml", f" && {GATE} }}}}", f" && {GATE} || true }}}}", "db-shard: runs on a draft"),
        ("test.yml", f"    if: ${{{{ {GATE} }}}}\n", "", "changes: runs on a draft"),
        ("test.yml", "if: ${{ always() }}", "if: ${{ success() }}", "could skip it on a draft"),
        (
            "image.yml",
            "if: ${{ !cancelled() && (github.event_name",
            f"if: ${{{{ !cancelled() && {GATE} && (github.event_name",
            "could skip it on a draft",
        ),
        ("test.yml", f"always() && {NOT_DRAFT}", "always()", "runs after the draft failure"),
        (
            "image.yml",
            f"!= 'success' && {NOT_DRAFT}",
            f"!= 'success' || x && {NOT_DRAFT}",
            "runs after the draft failure",
        ),
        (
            "openapi.yml",
            "    name: openapi\n",
            "    name: openapi\n    if: ${{ always() }}\n    if: ${{ always() }}\n",
            "more than one job-level if",
        ),
        ("openapi.yml", "    name: openapi\n", "    name: other\n", "no job: ['openapi']"),
    ],
)
def test_the_reader_can_fail(f: str, old: str, new: str, fault: str) -> None:
    workflows = pr_workflows()
    assert old in workflows[f], old
    got = faults({**workflows, f: workflows[f].replace(old, new, 1)})
    assert any(fault in problem for problem in got), got


def test_no_job_of_any_workflow_has_two_ifs() -> None:
    for path in sorted(WORKFLOWS.glob("*.y*ml")):
        for jid, block in jobs(path.read_text()).items():
            assert len(ifs_of(block)) <= 1, f"{path.name}:{jid}"


def test_merge_result_measures_and_posts_nothing_on_a_draft() -> None:
    text = (WORKFLOWS / "merge-result.yml").read_text()
    pull = "github.event_name == 'pull_request' && !github.event.pull_request.draft"
    want = {
        "announce": f"if: {pull}",
        "measure": f"if: {pull}",
        "report": f"if: always() && {pull}",
        "invalidate": "if: github.event_name != 'pull_request'",
    }
    assert {jid: " ".join(ifs_of(block)) for jid, block in jobs(text).items()} == want
    assert "types: [ opened, synchronize, reopened, ready_for_review, converted_to_draft ]" in text


# The draft verdict of the required `db-tests` does not rest on its first step alone: with `changes`
# skipped, the shards' skip is not excused (tests/test_ci_select.py holds the script to that).
def test_changes_is_skipped_on_a_draft_so_it_can_excuse_nothing() -> None:
    for f in ("test.yml", "image.yml"):
        block = jobs(pr_workflows()[f])["changes"]
        assert ifs_of(block) == ["if: ${{ " + GATE + " }}"]
