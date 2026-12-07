# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``recordAssistantChange`` and ``listAssistantChanges`` (R19; oaf-api#52).

M15 derives a reversal only from the audit entry of the forward call, read with
``M13.query_audit`` under the run's own credential. Two halves:

* **With the real M13**, an on-behalf-of run's own entries are found by that read: its entries
  carry its user as their actor (M01's source table, R5), and M13 records the run whose credential
  wrote each one (``run_id``, oaf-api#485 folded into oaf-api#53), which is what the run's read
  matches. ``test_with_the_real_audit_the_run_records_its_own_call`` holds it.
* **With M13's read planted** (``PlantedAuditReads``: every other part of the harness is real),
  the derivation and the record itself: what is refused, what is not undoable, the reversal of an
  update, and the record being the first one for a request.
"""

from datetime import UTC, datetime
from typing import Any

import pytest
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m13_observability import AuditFilter, AuditRecord
from oaf_kernel.contracts.m15_assistant import ChangeIn, ReversingCall
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import Page, PageParams

from tests.dbsupport import Install
from tests.m15.harness import RealAssistantHarness, code_of

NOT_RECORDED = "assistant.change_not_recorded"


class PlantedAuditReads:
    """M13 for M15: ``record_audit`` is the real log's; ``query_audit`` answers the entries a test
    planted for a request id, and only to the credential of the run named with them -- the rule
    M13 is to apply (only that run's own entries)."""

    def __init__(self, real: Any) -> None:
        self._real = real
        self.entries: dict[str, list[tuple[str, AuditEntry]]] = {}

    async def record_audit(self, ctx: TenantContext, entry: AuditEntry) -> None:
        await self._real.record_audit(ctx, entry)

    async def query_audit(
        self, ctx: TenantContext, flt: AuditFilter, params: PageParams
    ) -> Page[AuditRecord]:
        assert ctx.credential == "run" and flt.request_id is not None
        found = [
            AuditRecord(id=new_id("aud"), entry=entry, actor_name=None)
            for credential, entry in self.entries.get(flt.request_id, [])
            if credential == ctx.credential_hash.get_secret_value()
        ]
        return Page[AuditRecord](items=found)

    def plant(
        self,
        run: TenantContext,
        action: str,
        target: str,
        *,
        source: str = "assistant",
        before: dict[str, Any] | None = None,
        after: dict[str, Any] | None = None,
    ) -> str:
        request = new_id("req")
        entry = AuditEntry(
            tenant_id=run.tenant_id,
            actor=Actor(kind="user", id=run.actor.id),
            source=source,  # type: ignore[arg-type]
            action=action,
            target_kind="agent",
            target_id=target,
            before=before,
            after=after,
            at=datetime.now(UTC),
            request_id=request,
        )
        self.entries.setdefault(request, []).append((run.credential_hash.get_secret_value(), entry))
        return request


@pytest.fixture
async def planted(install: Install, fresh_db: str) -> Any:
    h = RealAssistantHarness(install, fresh_db)
    reads = PlantedAuditReads(None)
    h.audit_reads = reads
    await h.start()
    reads._real = h.audit
    try:
        yield h, reads
    finally:
        await h.close()


def _change(request: str, operation: str, target: str, revision: int) -> ChangeIn:
    return ChangeIn(
        request_id=request,
        operation_id=operation,
        target_kind="agent",
        target_id=target,
        revision_after=revision,
    )


async def test_with_the_real_audit_the_run_records_its_own_call(
    harness: RealAssistantHarness,
) -> None:
    """The run's own ``createAgent`` is found by the real M13 read and recorded; the person's own
    create of the same kind, under any request id the run claims, is not."""
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    conv = await a.start_conversation(ana, "build_agent", None)
    run = await harness.run_context_of(conv.id)
    created = await harness.forward_call(conv.id, "createAgent")
    change = await a.record_change(run, conv.id, created)
    assert change.reversing_call is not None and change.undoable
    by_hand = (await harness.service.create_agent(ana, "Leads", None)).id
    claimed = _change(ana.request_id, "createAgent", by_hand, 1)
    assert await code_of(a.record_change(run, conv.id, claimed)) == NOT_RECORDED
    assert harness.su.execute("SELECT count(*) FROM m15_assistant.changes").fetchone() == (1,)


async def test_an_update_records_the_audited_before_values_once(planted: Any) -> None:
    harness, reads = planted
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    conv = await a.start_conversation(ana, "build_agent", None)
    run = await harness.run_context_of(conv.id)
    agent = (await harness.service.create_agent(ana, "Leads", None)).id
    request = reads.plant(
        run,
        "agents.agent.updated",
        agent,
        before={"prompt": "first", "name": "Leads", "revision": 1},
        after={"prompt": "second", "name": "Leads", "revision": 2},
    )
    change = await a.record_change(run, conv.id, _change(request, "updateAgentDraft", agent, 2))
    assert change.state == "applied"
    assert change.reversing_call == ReversingCall(
        operation_id="updateAgentDraft",
        target_kind="agent",
        target_id=agent,
        body={"prompt": "first"},
        if_match=2,
    )
    again = await a.record_change(run, conv.id, _change(request, "updateAgentDraft", agent, 2))
    assert again.id == change.id
    recorded = [p for t, p in harness.events() if t == "assistant.change.recorded"]
    assert recorded == [
        {
            "change_id": change.id,
            "conversation_id": conv.id,
            "operation_id": "updateAgentDraft",
            "target_kind": "agent",
            "target_id": agent,
        }
    ]
    listed = await a.list_changes(ana, conv.id, None, PageParams())
    assert [c.id for c in listed.items] == [change.id]
    # The agent's draft is still at revision 1, not the 2 the entry claims: not undoable now.
    assert not listed.items[0].undoable
    bo = await harness.person("usr_bo", "t1")
    assert (await a.list_changes(bo, None, None, PageParams())).items == []


async def test_a_change_the_entry_does_not_describe_is_refused(planted: Any) -> None:
    harness, reads = planted
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    conv = await a.start_conversation(ana, "build_agent", None)
    run = await harness.run_context_of(conv.id)
    agent = (await harness.service.create_agent(ana, "Leads", None)).id
    other = (await harness.service.create_agent(ana, "Other", None)).id
    edit = reads.plant(
        run,
        "agents.agent.updated",
        agent,
        before={"prompt": "a", "revision": 1},
        after={"prompt": "b", "revision": 2},
    )
    # A person's call that matches the claim in every respect but its source.
    by_hand = reads.plant(
        run,
        "agents.agent.updated",
        agent,
        source="ui",
        before={"prompt": "a", "revision": 1},
        after={"prompt": "b", "revision": 2},
    )
    for claimed in (
        _change(edit, "createAgent", agent, 2),  # an edit passed off as a create
        _change(edit, "updateAgentDraft", agent, 3),  # a revision the call did not leave
        _change(edit, "updateAgentDraft", other, 2),  # another target
        _change(by_hand, "updateAgentDraft", agent, 2),  # a person's call
        _change(new_id("req"), "updateAgentDraft", agent, 2),  # a request never made
    ):
        assert await code_of(a.record_change(run, conv.id, claimed)) == NOT_RECORDED, claimed
    # Another conversation's run cannot read this run's entries, so cannot record its call.
    theirs = await a.start_conversation(ana, "build_agent", None)
    other_run = await harness.run_context_of(theirs.id)
    stolen = _change(edit, "updateAgentDraft", agent, 2)
    assert await code_of(a.record_change(other_run, theirs.id, stolen)) == NOT_RECORDED
    assert harness.su.execute("SELECT count(*) FROM m15_assistant.changes").fetchone() == (0,)


async def test_a_call_outside_the_undo_table_is_recorded_as_not_undoable(planted: Any) -> None:
    harness, reads = planted
    a = harness.assistant
    ana = await harness.person("usr_ana", "t1")
    conv = await a.start_conversation(ana, "build_agent", None)
    run = await harness.run_context_of(conv.id)
    agent = (await harness.service.create_agent(ana, "Leads", None)).id
    request = reads.plant(run, "agents.version.published", agent, after={"version": 1})
    change = await a.record_change(run, conv.id, _change(request, "publishAgent", agent, 1))
    assert change.reversing_call is None and not change.undoable
    row = harness.su.execute(
        "SELECT reversing_call FROM m15_assistant.changes WHERE request_id = %s", (request,)
    ).fetchone()
    assert row == (None,)
