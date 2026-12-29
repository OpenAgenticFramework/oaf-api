# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A ``listAgents`` row's ``avatar_file_id``: the same field, and the same value, as ``getAgent``.

In the unit suite because both halves need no database: the schema is the model's, and the row is
mapped by ``_summary`` from the columns the list statement already reads. That the list and
``getAgent`` answer the same id for a real agent, draft and published, is asserted against the
database in ``tests/m06/test_profile.py``.
"""

from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

from oaf_kernel.ids import from_uuid

from oaf_api.m06_agents.service import _summary
from oaf_api.m06_agents.types import Agent, AgentSummary


def _row(avatar: object) -> SimpleNamespace:
    return SimpleNamespace(
        id=uuid4(),
        name="A",
        state="draft",
        current_version=None,
        created_by="usr_x",
        live_definition=None,
        updated_at=datetime(2026, 12, 20, tzinfo=UTC),
        avatar_file_id=avatar,
        avatar_seed="agt_" + "0" * 32,
    )


def test_the_summary_field_is_the_full_agents_field() -> None:
    """Same type, same optional null default, same limits and description: one field, two shapes."""
    summary = AgentSummary.model_json_schema()["properties"]["avatar_file_id"]
    agent = Agent.model_json_schema()["properties"]["avatar_file_id"]
    assert summary == agent
    assert "avatar_file_id" not in AgentSummary.model_json_schema().get("required", [])
    assert AgentSummary.model_fields["avatar_file_id"].default is None


def test_a_row_with_a_picture_answers_its_file_id() -> None:
    stored = uuid4()
    assert _summary(_row(stored)).avatar_file_id == from_uuid(stored, "fil")


def test_a_row_without_a_picture_answers_null() -> None:
    summary = _summary(_row(None))
    assert summary.avatar_file_id is None
    assert summary.model_dump(mode="json")["avatar_file_id"] is None


def test_a_row_answers_its_robot_seed_as_getagent_does() -> None:
    """The robot (``avatar_seed``) is the row's, on the list as on ``getAgent``; always present."""
    assert _summary(_row(None)).avatar_seed == "agt_" + "0" * 32
    summary = AgentSummary.model_json_schema()["properties"]["avatar_seed"]
    assert summary == Agent.model_json_schema()["properties"]["avatar_seed"]
    assert "avatar_seed" in AgentSummary.model_json_schema()["required"]
