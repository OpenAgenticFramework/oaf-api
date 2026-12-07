# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The request shapes slice 2's agent draft takes (oaf-api#308), in the unit suite.

``updateAgentDraft``'s ``tools`` and the ``git`` engine setting, parsed exactly as the route parses
a body. The end-to-end test (S18) sends ``tools: [{tool_id, approval_off}]`` and
``engine_settings: {git: {connection_id, base_ref}}``; that body must parse, and the shapes a
mistaken client could send must not. What publish then does with them is asserted against the
database in ``tests/m06/test_publish_tools.py``.
"""

import pytest
from pydantic import ValidationError

from oaf_api.m06_agents.types import AgentDraftChange, GitSetting

S18_BODY = {
    "prompt": "Fix the typo and open a pull request.",
    "model": {"provider_id": "prv_" + "1" * 32, "model_name": "stub"},
    "engine": {"engine_id": "minimal", "version": "0.2.0"},
    "engine_settings": {"git": {"connection_id": "conn_" + "2" * 32, "base_ref": "main"}},
    "tools": [
        {"tool_id": t, "approval_off": t == "git.open_pull_request"}
        for t in ("files.list", "files.read", "files.write", "git.open_pull_request")
    ],
}


def test_the_end_to_end_tests_draft_body_parses() -> None:
    change = AgentDraftChange.model_validate(S18_BODY)
    assert change.tools is not None
    assert [(t.tool_id, t.schema_version, t.approval_off) for t in change.tools] == [
        ("files.list", None, False),
        ("files.read", None, False),
        ("files.write", None, False),
        ("git.open_pull_request", None, True),
    ]
    assert "tools" in change.changes()
    git = (change.engine_settings.__pydantic_extra__ or {})["git"]  # type: ignore[union-attr]
    assert GitSetting.model_validate(git).base_ref == "main"


@pytest.mark.parametrize(
    "tool",
    [
        {"tool_id": "files.read", "approval": True},  # a misspelled flag is not dropped silently
        {"tool_id": "Files.Read"},
        {"tool_id": ""},
        {"tool_id": "files.read", "schema_version": 0},
        {"approval_off": True},
    ],
)
def test_a_malformed_tool_is_refused(tool: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        AgentDraftChange.model_validate({"tools": [tool]})


def test_a_draft_names_at_most_fifty_tools() -> None:
    many = [{"tool_id": f"files.t{n}"} for n in range(51)]
    with pytest.raises(ValidationError):
        AgentDraftChange.model_validate({"tools": many})
    assert AgentDraftChange.model_validate({"tools": many[:50]}).tools is not None


@pytest.mark.parametrize(
    "base_ref",
    ["main", "release/1.2", "v1.0.0", "feature_x", "0123abcd", "oaf/run-0123abcd"],
)
def test_plain_refs_are_accepted(base_ref: str) -> None:
    assert GitSetting(connection_id="conn_x", base_ref=base_ref).base_ref == base_ref


@pytest.mark.parametrize(
    "base_ref",
    [
        "",
        "-main",
        "--upload-pack=touch /tmp/x",
        "main..other",
        "main other",
        "a//b",
        "main/",
        "main.",
        "main.lock",
        "HEAD@{1}",
        "x" * 256,
    ],
)
def test_a_ref_git_would_read_as_anything_else_is_refused(base_ref: str) -> None:
    with pytest.raises(ValidationError):
        GitSetting(connection_id="conn_x", base_ref=base_ref)
