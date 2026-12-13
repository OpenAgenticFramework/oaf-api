# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Memory kept under a key between runs (oaf-api#112), over a real database and the real M1."""

import asyncio

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.pagination import PageParams

from oaf_api.m06_agents.types import MAX_MEMORY_CHARS, MAX_MEMORY_KEYS, MEMORY_PREVIEW_CHARS
from tests.m06.test_memory import MemoryHarness, _code, mh

__all__ = ["mh"]

PAGE = "https://rival.example/prices"


async def _run_of(h: MemoryHarness, ref: str, tenant: str = "t1") -> TenantContext:
    """A run whose recorded scope says it runs ``ref``."""
    run = await h.context(tenant, "run")
    h.su.execute(
        "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by) "
        "VALUES (%s, %s, %s, 'usr_x')",
        (to_uuid(run.tenant_id, "ten"), to_uuid(run.actor.id, "run"), ref),
    )
    return run


async def _workflow(h: MemoryHarness, owner: TenantContext) -> str:
    """A workflow as M1 knows it: what decides who may read and edit it."""
    workflow = new_id("wf")
    h.su.execute(
        "INSERT INTO m01_identity.resources (tenant_id, kind, id, created_by) "
        "VALUES (%s, 'workflow', %s, %s)",
        (to_uuid(owner.tenant_id, "ten"), workflow, to_uuid(owner.actor.id, "usr")),
    )
    return workflow


async def test_a_later_run_reads_what_an_earlier_one_saved(mh: MemoryHarness) -> None:
    workflow = new_id("wf")
    first = await _run_of(mh, f"workflow:{workflow}:1")
    nothing = await mh.memory.read_memory(first, PAGE)
    assert (nothing.found, nothing.text, nothing.saved_at) == (False, "", None)
    await mh.memory.save_memory(first, PAGE, "Plan A 10 USD")
    # Another version, a test of the draft: the same workflow's memory.
    for ref in (f"workflow:{workflow}:2", f"workflow:{workflow}:{new_id('wfs')}"):
        later = await _run_of(mh, ref)
        assert (await mh.memory.read_memory(later, PAGE)).text == "Plan A 10 USD"
    saved = await mh.memory.save_memory(later, PAGE, "")
    again = await mh.memory.read_memory(first, PAGE)
    assert (again.found, again.text, again.saved_at) == (True, "", saved.saved_at)


async def test_a_run_reaches_only_its_own_workflows_or_agents_memory(mh: MemoryHarness) -> None:
    workflow = new_id("wf")
    run = await _run_of(mh, f"workflow:{workflow}:1")
    await mh.memory.save_memory(run, PAGE, "mine")
    agent, owner = await mh.agent()
    agent_run = await mh.run(agent, owner)
    strangers = (
        await _run_of(mh, f"workflow:{new_id('wf')}:1"),
        await _run_of(mh, f"workflow:{workflow}:1", tenant="t2"),
        agent_run,
    )
    for stranger in strangers:
        assert (await mh.memory.read_memory(stranger, PAGE)).found is False
        await mh.memory.save_memory(stranger, PAGE, "theirs")
    assert (await mh.memory.read_memory(run, PAGE)).text == "mine"
    # An agent's is seen with its notes by a person, and not handed to the agent unasked.
    notes = (await mh.memory.list_agent_notes(owner, agent, None, PageParams())).items
    assert [n.text for n in notes] == ["theirs"]
    assert await mh.memory.list_notes(agent_run, agent, None) == []
    # No owner, no memory: the assistant's run, a malformed scope, and a person.
    for ref in ("assistant:1", f"agent:{agent}:1", "workflow"):
        odd = await _run_of(mh, ref)
        assert await _code(mh.memory.save_memory(odd, PAGE, "x")) in {
            "auth.forbidden",
            "id.invalid",
        }
    assert await _code(mh.memory.read_memory(owner, PAGE)) == "auth.credential_kind_not_accepted"


async def test_memory_is_bounded_and_a_full_one_still_takes_a_known_key(mh: MemoryHarness) -> None:
    run = await _run_of(mh, f"workflow:{new_id('wf')}:1")
    assert await _code(mh.memory.save_memory(run, "k", "x" * (MAX_MEMORY_CHARS + 1))) == (
        "request.validation"
    )
    assert await _code(mh.memory.save_memory(run, "k", "a\x00b")) == "request.validation"
    for n in range(MAX_MEMORY_KEYS):
        await mh.memory.save_memory(run, f"k{n}", "x")
    assert await _code(mh.memory.save_memory(run, "one more", "x")) == "request.validation"
    await mh.memory.save_memory(run, "k0", "new")
    assert (await mh.memory.read_memory(run, "k0")).text == "new"


async def test_two_runs_saving_one_key_at_once_both_succeed(mh: MemoryHarness) -> None:
    workflow = new_id("wf")
    runs = [await _run_of(mh, f"workflow:{workflow}:1") for _ in range(5)]
    await asyncio.gather(*(mh.memory.save_memory(r, PAGE, str(n)) for n, r in enumerate(runs)))
    assert (await mh.memory.read_memory(runs[0], PAGE)).text in {"0", "1", "2", "3", "4"}


async def test_people_see_and_clear_a_workflows_memory(mh: MemoryHarness) -> None:
    owner = await mh.context("t1", "session", "owner")
    workflow = await _workflow(mh, owner)
    run = await _run_of(mh, f"workflow:{workflow}:1")
    for key, words in (("a", "x" * (MEMORY_PREVIEW_CHARS + 5)), ("b", "two"), ("c", "three")):
        await mh.memory.save_memory(run, key, words)
    seen = (await mh.memory.list_workflow_memory(owner, workflow)).items
    assert [(e.key, len(e.preview), e.characters, e.run_id) for e in seen] == [
        ("c", 5, 5, run.actor.id),
        ("b", 3, 3, run.actor.id),
        ("a", MEMORY_PREVIEW_CHARS, MEMORY_PREVIEW_CHARS + 5, run.actor.id),
    ]
    stranger = await mh.context("t2", "session", "owner")
    viewer = await mh.context("t1", "session", "viewer")
    for who in (stranger, viewer):
        assert await _code(mh.memory.clear_workflow_memory(who, workflow, None)) in {
            "workflow.not_found",
            "auth.forbidden",
        }
    assert await _code(mh.memory.list_workflow_memory(stranger, workflow)) == "workflow.not_found"
    assert await _code(mh.memory.list_workflow_memory(owner, "wf_x")) == "workflow.not_found"
    await mh.memory.clear_workflow_memory(owner, workflow, "b")
    assert [e.key for e in (await mh.memory.list_workflow_memory(owner, workflow)).items] == [
        "c",
        "a",
    ]
    await mh.memory.clear_workflow_memory(owner, workflow, None)
    assert (await mh.memory.list_workflow_memory(owner, workflow)).items == []


@pytest.mark.parametrize("columns", ["agent_id, workflow_id", "agent_id, thread_id"])
async def test_the_table_refuses_two_owners_and_a_key_on_a_thread(
    mh: MemoryHarness, columns: str
) -> None:
    import psycopg

    agent, owner = await mh.agent()
    with pytest.raises(psycopg.errors.CheckViolation):
        mh.su.execute(
            f"INSERT INTO m06_agents.notes (tenant_id, {columns}, key, text, run_id) "  # noqa: S608
            "VALUES (%s, %s, gen_random_uuid(), 'k', 'x', 'run_x')",
            (to_uuid(owner.tenant_id, "ten"), to_uuid(agent, "agt")),
        )
