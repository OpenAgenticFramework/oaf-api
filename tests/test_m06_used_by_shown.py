# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``getConnection``'s ``used_by`` agents (``_naming_users``): a caller who may not see an
agent's draft is answered from the version it is shown, as ``getAgent`` and ``listAgents`` do.

In the unit suite because the decision needs no database: the rows are what the one statement
of ``agents_naming_connection`` reads. The statement itself, over real agents, versions and
shares, is asserted in ``tests/m06/test_draft_access.py``.
"""

from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

from oaf_kernel.ids import from_uuid

from oaf_api.m06_agents.service import _naming_users


def _definition(name: str) -> dict[str, Any]:
    """The smallest published definition ``FrozenAgent`` reads back, under ``name``."""
    return {
        "configuration": {"name": name, "prompt": "p"},
        "model": {"model": {"provider_id": "prv_x", "model_name": "m"}, "provider_ids": ["prv_x"]},
        "engine_id": "e",
        "engine_version": "1",
    }


def _row(
    *,
    draft_hit: bool = False,
    live_hit: bool = False,
    shown_hit: bool = False,
    shown_definition: Any = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        id=uuid4(),
        name="Draft name",
        draft_hit=draft_hit,
        live_hit=live_hit,
        shown_hit=shown_hit,
        shown_definition=shown_definition,
    )


def _id(row: SimpleNamespace) -> str:
    agent_id: UUID = row.id
    return from_uuid(agent_id, "agt")


def test_a_draft_only_use_is_neither_listed_nor_counted_without_draft_access() -> None:
    row = _row(draft_hit=True, shown_definition=_definition("Live name"))
    assert _naming_users([row], {_id(row)}, set()) == ([], 0)


def test_the_shown_version_is_listed_under_its_own_name_without_draft_access() -> None:
    row = _row(shown_hit=True, live_hit=True, shown_definition=_definition("Live name"))
    assert _naming_users([row], {_id(row)}, set()) == ([(_id(row), "Live name")], 0)


def test_a_stopped_agents_last_live_version_is_what_is_shown() -> None:
    """A stopped agent has no live version, and ``getAgent`` shows the one that was live."""
    row = _row(shown_hit=True, shown_definition=_definition("Was live"))
    assert _naming_users([row], {_id(row)}, set()) == ([(_id(row), "Was live")], 0)


def test_a_shown_version_that_cannot_be_read_back_is_only_counted() -> None:
    row = _row(draft_hit=True, shown_hit=True, shown_definition={"bound_connection_ids": []})
    assert _naming_users([row], {_id(row)}, set()) == ([], 1)


def test_draft_access_keeps_the_draft_and_live_view_under_the_drafts_name() -> None:
    draft = _row(draft_hit=True)
    live = _row(live_hit=True, shown_hit=True, shown_definition=_definition("Live name"))
    stopped = _row(shown_hit=True, shown_definition=_definition("Was live"))
    rows = [draft, live, stopped]
    ids = {_id(r) for r in rows}
    assert _naming_users(rows, ids, ids) == (
        [(_id(draft), "Draft name"), (_id(live), "Draft name")],
        0,
    )


def test_an_unreadable_agent_is_counted_by_its_draft_or_live_use_only() -> None:
    draft = _row(draft_hit=True)
    live = _row(live_hit=True, shown_hit=True, shown_definition=_definition("Live name"))
    stopped = _row(shown_hit=True, shown_definition=_definition("Was live"))
    assert _naming_users([draft, live, stopped], set(), set()) == ([], 2)
