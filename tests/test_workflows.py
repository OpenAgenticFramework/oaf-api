# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Every third-party action in the workflows is pinned to a full commit SHA, its tag noted."""

import re
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"
_USES = re.compile(r"^\s*(?:-\s*)?uses:\s*(\S+)(.*)$")
_PINNED = re.compile(r"[\w.-]+/[\w.-]+(?:/[\w./-]+)?@[0-9a-f]{40}")


def test_every_action_is_pinned_to_a_commit() -> None:
    found = []
    for path in sorted(WORKFLOWS.glob("*.y*ml")):
        for n, line in enumerate(path.read_text().splitlines(), 1):
            m = _USES.match(line)
            if m is None:
                continue
            if m[1].startswith("./.github/actions/"):
                # A local action is this commit's own code; it must exist, and its own `uses:`
                # are held to the same rule by test_local_actions_pin_what_they_use.
                assert (WORKFLOWS.parent.parent / m[1] / "action.yml").is_file(), m[1]
                continue
            found.append(m[1])
            assert _PINNED.fullmatch(m[1]), f"{path.name}:{n}: {m[1]} is not pinned to a commit"
            assert re.fullmatch(r"\s*#\s*v\S+", m[2]), f"{path.name}:{n}: no tag comment"
    assert len(found) >= 19


def test_local_actions_pin_what_they_use() -> None:
    for action in sorted((WORKFLOWS.parent / "actions").glob("*/action.yml")):
        for n, line in enumerate(action.read_text().splitlines(), 1):
            m = _USES.match(line)
            if m is not None:
                assert _PINNED.fullmatch(m[1]), f"{action}:{n}: {m[1]} is not pinned to a commit"


# A key that can dispatch workflows must not be able to publish (ADR 0021 point 9).
_DISPATCH = re.compile(r"^\s*workflow_dispatch:", re.M)
_PUBLISHES = re.compile(r"^\s*(packages|contents|id-token|deployments):\s*write", re.M)


def test_no_publishing_workflow_is_dispatch_triggered() -> None:
    publishing = [p for p in sorted(WORKFLOWS.glob("*.y*ml")) if _PUBLISHES.search(p.read_text())]
    assert any(p.name == "image.yml" for p in publishing)  # the check sees the one that publishes
    for path in publishing:
        assert not _DISPATCH.search(path.read_text()), f"{path.name} publishes and is dispatchable"


def test_kernel_contract_workflow_names_the_kernel_commit() -> None:
    text = (WORKFLOWS / "kernel-contract.yml").read_text()
    assert "run-name: kernel-contract ${{ inputs.kernel_sha || 'nightly' }}\n" in text
    assert "- cron: '30 2 * * *'\n" in text
    assert re.search(r"workflow_dispatch:\n\s+inputs:\n\s+kernel_sha:\n", text)
    assert "cancel-in-progress: false" in text
    # Installed in place of the pin, and the pin left untouched.
    assert 'uv pip install --reinstall-package oaf-kernel "oaf-kernel @ git+' in text
    assert "git diff --exit-code -- pyproject.toml uv.lock" in text
    assert "uv run --no-sync pytest tests/contract " in text
    assert "scripts/kernel_contract_report.py" in text
    assert "secrets." not in text.replace("secrets.OAF_KERNEL_DEPLOY_KEY", "")


# Audit G56: the runtime licence check runs on every pull request, on the runtime set only.
def test_licences_workflow_checks_the_runtime_set() -> None:
    text = (WORKFLOWS / "licences.yml").read_text()
    assert re.search(r"^\s+pull_request:$", text, re.M), "the check must run on every pull request"
    assert "uv sync --frozen --no-dev\n" in text
    assert ".venv/bin/python -I scripts/licences/check_licences.py" in text
    assert "--allowlist scripts/licences/allowlist.txt" in text
    assert "--repo-licence Apache-2.0" in text  # glue#587
    assert "continue-on-error" not in text
    assert "secrets." not in text.replace("secrets.OAF_KERNEL_DEPLOY_KEY", "")


# A push to main publishes an image pinned by commit, so downstream pins need no version bump and
# tag; the tag-matches-pyproject check still applies only to tag pushes.
def test_image_workflow_publishes_main_by_commit() -> None:
    text = (WORKFLOWS / "image.yml").read_text()
    assert re.search(r"^  push:\n    branches: \[ main \]\n    tags: \[ 'v\*' \]\n", text, re.M)
    assert "type=sha,format=long\n" in text
    assert "org.opencontainers.image.revision=${{ github.sha }}\n" in text
    assert "&& !startsWith(github.ref, 'refs/tags/') && github.ref != 'refs/heads/main'\n" in text
    tag_check = text.split("- name: The tag matches pyproject.toml\n", 1)[1]
    assert tag_check.startswith("        if: startsWith(github.ref, 'refs/tags/')\n")
    assert 'echo "containerimage.digest: $DIGEST"' in text
