# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``_running_agent``: the agent a run scope's ``version_ref`` names, and nothing for any other
shape (a malformed value must admit nothing)."""

import pytest

from oaf_api.m01_identity.authorize import _running_agent


def test_the_running_agent_is_read_from_the_version_ref() -> None:
    assert _running_agent("agent:agt_1:3") == "agt_1"


@pytest.mark.parametrize(
    "ref",
    [
        None,
        "",
        "agent:agt_1",
        "agent:agt_1:",
        "agent:agt_1:x",
        "agent::1",
        "flow:agt_1:1",
        "agent:agt_1:1:2",
    ],
)
def test_any_other_shape_names_no_agent(ref: str | None) -> None:
    assert _running_agent(ref) is None
