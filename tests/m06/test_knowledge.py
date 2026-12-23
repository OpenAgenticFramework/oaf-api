# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's knowledge sources, immutable sets and ingestion writes over the real M6 (oaf-api#49;
ADR 0005 rules 2 and 7; contract M06 section 3 *Knowledge*)."""

import ast
import asyncio
import json
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef, Run
from oaf_kernel.editlock import LOCK_LEASE
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid

from oaf_api.events.dispatch import m06_run_id
from oaf_api.m06_agents import knowledge as knowledge_module
from oaf_api.m06_agents import search as search_module
from oaf_api.m06_agents.events import TestRunEnded, fail_unfinished_ingestion
from oaf_api.m06_agents.knowledge import (
    NOT_STARTED,
    AddKnowledgeSourceRequest,
    CompleteKnowledgeSetRequest,
    KnowledgeChunkIn,
    PostgresKnowledge,
    SourcePagesWithoutText,
)
from oaf_api.m06_agents.types import AgentDraftChange, AgentModelChoice, EngineChoice
from tests.m06.harness import MINIMAL, STUB_MODEL, STUB_PROVIDER, RealAgentsHarness
from tests.m06.knowledge_support import EMBEDDER, KnowledgeKit, missing_set


async def _code(awaitable: object) -> str | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


@pytest.fixture
def kit(harness: RealAgentsHarness) -> KnowledgeKit:
    return KnowledgeKit(harness)


def _chunk(
    source: str, n: int = 0, text: str = "planted text", **extra: object
) -> KnowledgeChunkIn:
    return KnowledgeChunkIn(source_id=source, chunk_no=n, text=text, tokens=3, **extra)  # type: ignore[arg-type]


OK = CompleteKnowledgeSetRequest(ok=True, token_count=3)


def _events(kit: KnowledgeKit, event_type: str) -> list[dict[str, object]]:
    rows = kit.h.su.execute(
        "SELECT payload FROM m06_agents.outbox WHERE type = %s ORDER BY seq", (event_type,)
    ).fetchall()
    return [dict(r[0]) for r in rows]


# --- immutability ---------------------------------------------------------------------------


async def test_knowledge_set_is_immutable_once_ready(kit: KnowledgeKit) -> None:
    owner = await kit.owner()
    agent = await kit.agent(owner)
    source = await kit.add_text(owner, agent, "five words of planted text")
    kset = kit.set_of(agent)
    assert kset is not None and kit.set_row(kset).status == "building"
    run = kit.ingestion.runs[kset]
    await kit.knowledge.write_chunks(run, kset, [_chunk(source)])
    done = await kit.knowledge.complete_set(run, kset, OK)
    assert done.status == "ready" and done.token_count == 3
    # The service refuses every later write, from the set's own ingestion run.
    assert await _code(kit.knowledge.write_chunks(run, kset, [_chunk(source, 1)])) == (
        "knowledge.set_immutable"
    )
    assert await _code(kit.knowledge.complete_set(run, kset, OK)) == "knowledge.set_immutable"
    # And the database refuses them from anyone, the cluster administrator included.
    for statement in (
        "INSERT INTO m06_agents.knowledge_chunks (tenant_id, knowledge_set_id, source_id, "
        "chunk_no, text, tokens, tsv) SELECT tenant_id, knowledge_set_id, source_id, 9, 'x', 1, "
        "to_tsvector('simple', 'x') FROM m06_agents.knowledge_chunks WHERE knowledge_set_id = %s",
        "UPDATE m06_agents.knowledge_chunks SET text = 'rewritten' WHERE knowledge_set_id = %s",
        "UPDATE m06_agents.knowledge_sets SET token_count = 1 WHERE id = %s",
    ):
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="immutable"):
            kit.h.su.execute(statement, (to_uuid(kset, "kset"),))
    row = kit.h.su.execute(
        "SELECT text FROM m06_agents.knowledge_chunks WHERE knowledge_set_id = %s",
        (to_uuid(kset, "kset"),),
    ).fetchall()
    assert [r[0] for r in row] == ["planted text"]


async def test_a_building_set_takes_chunks_and_a_retry_replaces_them(kit: KnowledgeKit) -> None:
    """The control for the test above: before it is finished, the same run may write and write
    again (an ingestion retry), so the refusal above is about ``ready`` and nothing else."""
    owner = await kit.owner()
    agent = await kit.agent(owner)
    source = await kit.add_text(owner, agent, "text")
    kset = kit.set_of(agent)
    assert kset is not None
    run = kit.ingestion.runs[kset]
    await kit.knowledge.write_chunks(run, kset, [_chunk(source, text="first try")])
    await kit.knowledge.write_chunks(run, kset, [_chunk(source, text="second try")])
    rows = kit.h.su.execute(
        "SELECT text FROM m06_agents.knowledge_chunks WHERE knowledge_set_id = %s",
        (to_uuid(kset, "kset"),),
    ).fetchall()
    assert [r[0] for r in rows] == ["second try"]


# --- reuse ----------------------------------------------------------------------------------


async def test_unchanged_knowledge_reuses_its_set(kit: KnowledgeKit) -> None:
    """The draft half of ``test_unchanged_knowledge_reuses_set_across_versions``: what publish pins
    is the draft's set (oaf-api#47), so a draft whose sources did not change keeps its set, and
    one whose sources changed back finds the set it had."""
    owner = await kit.owner()
    agent = await kit.agent(owner)
    first = await kit.add_text(owner, agent, "first source")
    one = kit.set_of(agent)
    assert one is not None
    await kit.ingest(one, [(first, "first source", 2)])
    revision = kit.h.su.execute(
        "SELECT draft_revision FROM m06_agents.agents WHERE id = %s", (to_uuid(agent, "agt"),)
    ).fetchone()[0]
    await kit.h.service.update_agent_draft(
        owner, agent, revision, AgentDraftChange(prompt="only the prompt changed")
    )
    assert kit.set_of(agent) == one
    second = await kit.add_text(owner, agent, "second source")
    two = kit.set_of(agent)
    assert two not in (None, one) and kit.set_row(two).status == "building"
    await kit.knowledge.remove_knowledge_source(owner, agent, second)
    assert kit.set_of(agent) == one
    # Two sets were built, not three: going back reused the ready one and started no run.
    assert [p.knowledge_set_id for p in kit.ingestion.started] == [one, two]
    await kit.knowledge.remove_knowledge_source(owner, agent, first)
    assert kit.set_of(agent) is None
    # The set a version may pin outlives its sources: its chunks and source names are kept.
    assert kit.set_row(one).status == "ready"


async def test_a_new_embedding_model_builds_a_new_set(kit: KnowledgeKit) -> None:
    owner = await kit.owner()
    agent = await kit.agent(owner)
    source = await kit.add_text(owner, agent, "text")
    plain = kit.set_of(agent)
    kit.defaults.embedding_model = EMBEDDER
    await kit.knowledge.remove_knowledge_source(owner, agent, source)
    await kit.add_text(owner, agent, "text")
    assert kit.set_of(agent) != plain
    assert kit.ingestion.started[-1].embedding_model == EMBEDDER
    assert kit.ingestion.started[0].embedding_model is None


async def test_a_failed_set_is_never_reused(kit: KnowledgeKit) -> None:
    owner = await kit.owner()
    agent = await kit.agent(owner)
    first = await kit.add_text(owner, agent, "first")
    one = kit.set_of(agent)
    assert one is not None
    run = kit.ingestion.runs[one]
    failed = CompleteKnowledgeSetRequest(ok=False, reason_code="unparseable_file")
    assert (await kit.knowledge.complete_set(run, one, failed)).status == "failed"
    second = await kit.add_text(owner, agent, "second")
    await kit.knowledge.remove_knowledge_source(owner, agent, second)
    rebuilt = kit.set_of(agent)
    assert rebuilt not in (None, one)
    assert first  # the same single source, built again


# --- the draft write rules ------------------------------------------------------------------


async def test_source_changes_need_a_draft_and_the_live_lock(kit: KnowledgeKit) -> None:
    owner = await kit.owner()
    other = await kit.owner()
    agent = await kit.agent(owner)
    source = await kit.add_text(owner, agent, "kept")
    body = AddKnowledgeSourceRequest(text="more")
    # Somebody else holds the lock.
    assert await _code(kit.knowledge.add_knowledge_source(other, agent, body)) == "agent.locked"
    assert await _code(kit.knowledge.remove_knowledge_source(other, agent, source)) == (
        "agent.locked"
    )
    # The holder's lease ran out.
    await kit.h.advance(LOCK_LEASE + timedelta(seconds=1))
    assert await _code(kit.knowledge.add_knowledge_source(owner, agent, body)) == (
        "agent.lock_not_held"
    )
    await kit.h.service.acquire_lock(owner, agent)
    assert await _code(kit.knowledge.add_knowledge_source(owner, agent, body)) is None
    sources = (await kit.knowledge.get_agent_knowledge(owner, agent)).sources
    assert [s.name for s in sources] == ["kept", "more"]


async def test_knowledge_source_can_be_removed_from_a_published_agents_draft(
    kit: KnowledgeKit,
) -> None:
    """OpenAgenticFramework#597: a published agent's sources are its next version's draft; the
    live version keeps the immutable set it pinned."""
    owner = await kit.owner()
    agent = await kit.agent(owner)
    source = await kit.add_text(owner, agent, "kept with the version")
    kit.h.su.execute(
        "UPDATE m06_agents.agents SET state = 'published', current_version = 1 WHERE id = %s",
        (to_uuid(agent, "agt"),),
    )
    assert await _code(kit.knowledge.remove_knowledge_source(owner, agent, source)) is None


async def test_removing_a_source_of_another_agent_is_not_found(kit: KnowledgeKit) -> None:
    owner = await kit.owner()
    mine, theirs = await kit.agent(owner, "Mine"), await kit.agent(owner, "Theirs")
    their_source = await kit.add_text(owner, theirs, "theirs")
    for source in (their_source, new_id("ksrc"), "not-an-id"):
        assert await _code(kit.knowledge.remove_knowledge_source(owner, mine, source)) == (
            "knowledge.source_not_found"
        )
    assert [s.id for s in (await kit.knowledge.get_agent_knowledge(owner, theirs)).sources] == [
        their_source
    ]


async def test_every_source_change_is_audited_and_bumps_the_draft(kit: KnowledgeKit) -> None:
    owner = await kit.owner()
    agent = await kit.agent(owner)
    before = kit.h.su.execute(
        "SELECT draft_revision FROM m06_agents.agents WHERE id = %s", (to_uuid(agent, "agt"),)
    ).fetchone()[0]
    source = await kit.add_text(owner, agent, "audited")
    await kit.knowledge.remove_knowledge_source(owner, agent, source)
    after = kit.h.su.execute(
        "SELECT draft_revision FROM m06_agents.agents WHERE id = %s", (to_uuid(agent, "agt"),)
    ).fetchone()[0]
    assert after == before + 2
    actions = kit.h.audit_actions("t1")
    assert actions.count("agents.knowledge_source.added") == 1
    assert actions.count("agents.knowledge_source.removed") == 1


# --- starting ingestion ---------------------------------------------------------------------


async def test_ingestion_input_names_the_set_its_sources_and_the_model(kit: KnowledgeKit) -> None:
    kit.defaults.embedding_model = EMBEDDER
    owner = await kit.owner()
    agent = await kit.agent(owner)
    await kit.add_text(owner, agent, "hola mundo", language="spanish")
    url = await kit.knowledge.add_knowledge_source(
        owner, agent, AddKnowledgeSourceRequest(url="https://docs.example.com/guide")
    )
    started = kit.ingestion.started[-1]
    assert started.knowledge_set_id == kit.set_of(agent) and started.agent_id == agent
    assert started.embedding_model == EMBEDDER
    assert [(s.kind, s.language, s.text, s.url) for s in started.sources] == [
        ("text", "spanish", "hola mundo", None),
        ("url", "simple", None, "https://docs.example.com/guide"),
    ]
    assert url.kind == "url" and url.status == "pending"
    # The run start_run answered is recorded on the set.
    kset = started.knowledge_set_id
    assert kit.set_row(kset).ingestion_run_id == kit.ingestion.runs[kset].actor.id


async def test_a_process_that_cannot_start_a_run_refuses_and_writes_nothing(
    kit: KnowledgeKit,
) -> None:
    knowledge = PostgresKnowledge(
        kit.h.engine,
        kit.h.audit,
        kit.h.m01.authorizer,
        kit.defaults,
        None,
        files=kit.files,
        clock=kit.h.now,
    )
    owner = await kit.owner()
    agent = await kit.agent(owner)
    body = AddKnowledgeSourceRequest(text="never stored")
    assert await _code(knowledge.add_knowledge_source(owner, agent, body)) == (
        "platform.unavailable"
    )
    assert (await knowledge.get_agent_knowledge(owner, agent)).sources == []
    count = kit.h.su.execute("SELECT count(*) FROM m06_agents.knowledge_sets").fetchone()[0]
    assert count == 0


async def test_a_start_that_fails_fails_the_set_and_says_so(kit: KnowledgeKit) -> None:
    owner = await kit.owner()
    agent = await kit.agent(owner)
    kit.ingestion.fail = True
    body = AddKnowledgeSourceRequest(text="added, not built")
    assert await _code(kit.knowledge.add_knowledge_source(owner, agent, body)) == (
        "platform.unavailable"
    )
    shown = await kit.knowledge.get_agent_knowledge(owner, agent)
    assert [s.status for s in shown.sources] == ["failed"]
    assert shown.status == "failed" and shown.knowledge_set is not None
    assert shown.knowledge_set.reason_code == NOT_STARTED
    assert _events(kit, "agents.knowledge_set.failed")[-1]["reason_code"] == NOT_STARTED


# --- who may write a set ----------------------------------------------------------------------


async def test_chunk_endpoints_admit_only_the_sets_own_ingestion_run(kit: KnowledgeKit) -> None:
    owner = await kit.owner()
    agent = await kit.agent(owner)
    source = await kit.add_text(owner, agent, "planted")
    kset = kit.set_of(agent)
    assert kset is not None
    other_agent = await kit.agent(owner, "Other")
    await kit.add_text(owner, other_agent, "other")
    other_set = kit.set_of(other_agent)
    # A run of the same tenant whose scope names another set.
    stranger = await kit.run_for(owner.tenant_id, agent_id=other_agent, knowledge_set_id=other_set)
    # A run whose scope names this very set but which is not the run start_run recorded.
    impostor = await kit.run_for(owner.tenant_id, agent_id=agent, knowledge_set_id=kset)
    for run in (stranger, impostor):
        assert await _code(kit.knowledge.write_chunks(run, kset, [_chunk(source)])) == (
            "auth.forbidden"
        )
        assert await _code(kit.knowledge.complete_set(run, kset, OK)) == "auth.forbidden"
    # A person is not an ingestion run.
    assert await _code(kit.knowledge.write_chunks(owner, kset, [_chunk(source)])) == (
        "auth.credential_kind_not_accepted"
    )
    # The control: the set's own run writes.
    own = kit.ingestion.runs[kset]
    assert await _code(kit.knowledge.write_chunks(own, kset, [_chunk(source)])) is None
    assert kit.set_row(kset).status == "building"


async def _lock_waiters(kit: KnowledgeKit, at_least: int) -> bool:
    """Whether ``at_least`` sessions of this database wait on a row lock (bounded: 5 s)."""
    for _ in range(100):
        row = kit.h.su.execute(
            "SELECT count(*) FROM pg_stat_activity "
            "WHERE datname = current_database() AND wait_event_type = 'Lock'"
        ).fetchone()
        if row is not None and row[0] >= at_least:
            return True
        await asyncio.sleep(0.05)
    return False


async def test_writes_racing_start_run_wait_and_only_the_run_it_names_is_admitted(
    kit: KnowledgeKit,
) -> None:
    """The run can be claimed before ``start_run`` answers. A write arriving in that window -- by
    the run being started, and by another run whose scope names the same set -- waits on the set
    row ``_start`` holds, and once the started run is recorded only that run is admitted. The
    other is refused, nothing it sent is stored, and the set is never claimed by it."""
    owner = await kit.owner()
    agent = await kit.agent(owner)
    racing: list[asyncio.Task[str | None]] = []
    impostors: list[str] = []

    async def write_in_the_window(payload: object) -> None:
        kset = payload.knowledge_set_id  # type: ignore[attr-defined]
        source = payload.sources[0].source_id  # type: ignore[attr-defined]
        impostor = await kit.run_for(owner.tenant_id, agent_id=agent, knowledge_set_id=kset)
        impostors.append(impostor.actor.id)
        named = kit.ingestion.runs[kset]
        racing.append(
            asyncio.ensure_future(
                _code(kit.knowledge.write_chunks(impostor, kset, [_chunk(source, text="theirs")]))
            )
        )
        racing.append(
            asyncio.ensure_future(
                _code(kit.knowledge.write_chunks(named, kset, [_chunk(source, 1, "named")]))
            )
        )
        assert await _lock_waiters(kit, 2), "the racing writes did not wait on the set row"

    kit.ingestion.before_answer = write_in_the_window
    await kit.add_text(owner, agent, "contested")
    impostor_code, named_code = [await t for t in racing]
    assert (impostor_code, named_code) == ("auth.forbidden", None)
    kset = kit.set_of(agent)
    assert kset is not None
    row = kit.set_row(kset)
    assert (row.status, row.ingestion_run_id) == ("building", kit.ingestion.runs[kset].actor.id)
    assert row.ingestion_run_id not in impostors
    texts = kit.h.su.execute(
        "SELECT text FROM m06_agents.knowledge_chunks WHERE knowledge_set_id = %s",
        (to_uuid(kset, "kset"),),
    ).fetchall()
    assert [t[0] for t in texts] == ["named"]


async def test_a_run_start_run_did_not_name_never_completes_a_set(kit: KnowledgeKit) -> None:
    """``start_run`` answers some run; a different run whose scope names the set can neither
    write nor complete it, so a set is never left ready by a run that was not started for it."""
    owner = await kit.owner()
    agent = await kit.agent(owner)
    kit.ingestion.answer = "run_" + "f" * 32
    source = await kit.add_text(owner, agent, "answered for another run")
    kset = kit.set_of(agent)
    assert kset is not None
    scoped = kit.ingestion.runs[kset]  # scoped to the set, but not the run start_run named
    assert await _code(kit.knowledge.write_chunks(scoped, kset, [_chunk(source)])) == (
        "auth.forbidden"
    )
    assert await _code(kit.knowledge.complete_set(scoped, kset, OK)) == "auth.forbidden"
    row = kit.set_row(kset)
    assert (row.status, row.ingestion_run_id) == ("building", kit.ingestion.answer)


async def test_an_audit_failure_does_not_strand_a_building_set(kit: KnowledgeKit) -> None:
    """The draft write commits before the audit is written. If the audit write fails, the new set
    would stay building with no run to build it, so it is failed and no run is started."""
    owner = await kit.owner()
    agent = await kit.agent(owner)

    class BrokenAudit:
        async def record_audit(self, ctx: object, entry: object) -> None:
            raise ApiError("platform.unavailable", status=503)

    kit.knowledge._audit = BrokenAudit()
    body = AddKnowledgeSourceRequest(text="added, audit lost")
    assert await _code(kit.knowledge.add_knowledge_source(owner, agent, body)) == (
        "platform.unavailable"
    )
    kset = kit.set_of(agent)
    assert kset is not None
    row = kit.set_row(kset)
    assert (row.status, row.reason_code) == ("failed", NOT_STARTED)
    assert kit.ingestion.started == []


async def test_source_status_follows_only_the_drafts_current_set(kit: KnowledgeKit) -> None:
    """An older set finishing changes nothing on sources a newer set covers: only the draft's
    current set's outcome is shown on its sources."""
    owner = await kit.owner()
    agent = await kit.agent(owner)
    first = await kit.add_text(owner, agent, "first")
    older = kit.set_of(agent)
    second = await kit.add_text(owner, agent, "second")
    current = kit.set_of(agent)
    assert older is not None and current is not None and older != current
    await kit.knowledge.complete_set(
        kit.ingestion.runs[older],
        older,
        CompleteKnowledgeSetRequest(ok=False, reason_code="superseded"),
    )

    def statuses() -> list[str]:
        rows = kit.h.su.execute(
            "SELECT status FROM m06_agents.knowledge_sources WHERE id = ANY (%s) "
            "ORDER BY created_at, id",
            ([to_uuid(first, "ksrc"), to_uuid(second, "ksrc")],),
        ).fetchall()
        return [r[0] for r in rows]

    assert statuses() == ["pending", "pending"]
    await kit.ingest(current, [(first, "first", 2), (second, "second", 2)])
    assert statuses() == ["ready", "ready"]


async def test_a_chunk_names_a_source_of_its_own_set(kit: KnowledgeKit) -> None:
    owner = await kit.owner()
    agent = await kit.agent(owner)
    await kit.add_text(owner, agent, "mine")
    kset = kit.set_of(agent)
    other = await kit.agent(owner, "Other")
    foreign = await kit.add_text(owner, other, "not this set's")
    run = kit.ingestion.runs[kset]  # type: ignore[index]
    for source in (foreign, new_id("ksrc"), "not-an-id"):
        with pytest.raises(ApiError) as refused:
            await kit.knowledge.write_chunks(run, kset, [_chunk(source)])  # type: ignore[arg-type]
        assert refused.value.code == "request.validation"
        assert refused.value.details == {"field": "chunks[0].source_id"}


async def test_completion_must_agree_with_the_chunks_embeddings(kit: KnowledgeKit) -> None:
    owner = await kit.owner()
    agent = await kit.agent(owner)
    source = await kit.add_text(owner, agent, "text")
    kset = kit.set_of(agent)
    assert kset is not None
    run = kit.ingestion.runs[kset]
    await kit.knowledge.write_chunks(
        run, kset, [_chunk(source, embedding=[1.0, 0.0, 0.0], embedding_model="embed-3")]
    )
    for outcome in (
        CompleteKnowledgeSetRequest(ok=True),  # embedded chunks, no model reported
        CompleteKnowledgeSetRequest(ok=True, embedding_model="other", embedding_dimension=3),
        CompleteKnowledgeSetRequest(ok=True, embedding_model="embed-3", embedding_dimension=4),
    ):
        assert await _code(kit.knowledge.complete_set(run, kset, outcome)) == ("request.validation")
    assert kit.set_row(kset).status == "building"
    agreed = CompleteKnowledgeSetRequest(ok=True, embedding_model="embed-3", embedding_dimension=3)
    done = await kit.knowledge.complete_set(run, kset, agreed)
    assert (done.status, done.embedding_model, done.embedding_dimension) == ("ready", "embed-3", 3)


async def test_ready_and_failed_sets_emit_their_events(kit: KnowledgeKit) -> None:
    owner = await kit.owner()
    agent, kset, _ = await kit.ready_set(owner, ["one source"])
    assert _events(kit, "agents.knowledge_set.ready")[-1] == {
        "agent_id": agent,
        "knowledge_set_id": kset,
        "mode": "prompt",
        "embedded": False,
    }
    other = await kit.agent(owner, "B")
    await kit.add_text(owner, other, "bad")
    bad = kit.set_of(other)
    assert bad is not None
    await kit.knowledge.complete_set(
        kit.ingestion.runs[bad], bad, CompleteKnowledgeSetRequest(ok=False, reason_code="no_text")
    )
    assert _events(kit, "agents.knowledge_set.failed")[-1] == {
        "agent_id": other,
        "knowledge_set_id": bad,
        "reason_code": "no_text",
    }


async def test_large_knowledge_is_marked_indexed_and_counts_tokens_per_source(
    kit: KnowledgeKit,
) -> None:
    owner = await kit.owner()
    agent, kset, sources = await kit.ready_set(owner, ["a", "b"], tokens=10_001)
    shown = await kit.knowledge.get_agent_knowledge(owner, agent)
    assert (shown.status, shown.mode, shown.token_count) == ("ready", "indexed", 20_002)
    assert [(s.id, s.status, s.token_count) for s in shown.sources] == [
        (sources[0], "ready", 10_001),
        (sources[1], "ready", 10_001),
    ]
    assert json.loads(json.dumps(shown.model_dump(mode="json")))["knowledge_set"]["id"] == kset


async def test_a_file_source_needs_a_file_the_caller_can_read(kit: KnowledgeKit) -> None:
    """A file id is read by the ingestion system run, so the editor must be able to read it
    first: another tenant's file, a same-tenant file without access and a malformed id are all
    ``file.not_found``, asked of M18 as the caller, and nothing is written."""
    owner = await kit.owner()
    agent = await kit.agent(owner)
    stranger = await kit.owner("t2")
    theirs = new_id("fil")
    kit.files.readable.add((stranger.tenant_id, stranger.actor.id, theirs))
    colleague = await kit.owner()
    unshared = new_id("fil")
    kit.files.readable.add((colleague.tenant_id, colleague.actor.id, unshared))
    for file_id in (theirs, unshared, new_id("fil"), "not-a-file-id"):
        body = AddKnowledgeSourceRequest(file_id=file_id)
        assert await _code(kit.knowledge.add_knowledge_source(owner, agent, body)) == (
            "file.not_found"
        )
    assert {a[:2] for a in kit.files.asked} == {(owner.tenant_id, owner.actor.id)}
    assert (await kit.knowledge.get_agent_knowledge(owner, agent)).sources == []
    assert kit.ingestion.started == []
    assert kit.h.su.execute("SELECT count(*) FROM m06_agents.knowledge_sets").fetchone()[0] == 0
    # The control: a file the caller can read is admitted and handed to ingestion.
    mine = new_id("fil")
    kit.files.readable.add((owner.tenant_id, owner.actor.id, mine))
    added = await kit.knowledge.add_knowledge_source(
        owner, agent, AddKnowledgeSourceRequest(file_id=mine)
    )
    assert (added.kind, added.file_id, added.name) == ("file", mine, "planted.pdf")
    assert kit.ingestion.started[-1].sources[0].file_id == mine


async def _file_source(kit: KnowledgeKit, owner: TenantContext) -> tuple[str, str, str]:
    """An agent with one file source: the agent, its building set and the file."""
    agent, file_id = await kit.agent(owner), new_id("fil")
    kit.files.readable.add((owner.tenant_id, owner.actor.id, file_id))
    await kit.knowledge.add_knowledge_source(
        owner, agent, AddKnowledgeSourceRequest(file_id=file_id)
    )
    kset = kit.set_of(agent)
    assert kset is not None
    return agent, kset, file_id


async def test_only_the_run_building_a_set_reads_its_files_and_only_while_it_builds(
    kit: KnowledgeKit,
) -> None:
    owner, stranger = await kit.owner(), await kit.owner("t2")
    agent, kset, file_id = await _file_source(kit, owner)
    _, other_set, other_file = await _file_source(kit, owner)
    _, their_set, _ = await _file_source(kit, stranger)
    run = kit.ingestion.runs[kset]
    other, theirs = kit.ingestion.runs[other_set], kit.ingestion.runs[their_set]
    ordinary = await kit.run_for(owner.tenant_id, agent_id=agent)

    async def reads(ctx: TenantContext, file: str) -> bool:
        return await kit.knowledge.ingestion_reads(ctx, ctx.actor.id, file)

    assert await reads(run, file_id)
    assert await reads(other, other_file)
    assert not await reads(run, other_file)
    assert not await reads(other, file_id)
    assert not await reads(theirs, file_id)
    assert not await reads(ordinary, file_id)
    assert not await reads(run, new_id("fil"))
    # Another tenant's credential that names the right run is still behind the tenant wall.
    assert not await kit.knowledge.ingestion_reads(theirs, run.actor.id, file_id)
    failed = CompleteKnowledgeSetRequest(ok=False, reason_code="no_text")
    await kit.knowledge.complete_set(run, kset, failed)
    assert not await reads(run, file_id)


async def test_a_run_claimed_before_it_is_recorded_waits_and_then_reads_its_file(
    kit: KnowledgeKit,
) -> None:
    early: list[asyncio.Task[bool]] = []

    async def claimed(payload: Any) -> None:
        run = kit.ingestion.runs[payload.knowledge_set_id]
        file_id = payload.sources[0].file_id
        early.append(asyncio.create_task(kit.knowledge.ingestion_reads(run, run.actor.id, file_id)))
        await asyncio.sleep(0.3)
        assert not early[0].done()

    kit.ingestion.before_answer = claimed
    await _file_source(kit, await kit.owner())
    assert await asyncio.wait_for(early[0], 5)


async def test_a_set_that_names_no_run_takes_no_write(kit: KnowledgeKit) -> None:
    """A set whose run is not recorded (its start failed, or has not answered) is written by
    nobody: not by a run scoped to another set, and not by one scoped to this very set."""
    owner = await kit.owner()
    agent = await kit.agent(owner)
    source = await kit.add_text(owner, agent, "unrecorded")
    kset = kit.set_of(agent)
    assert kset is not None
    kit.h.su.execute(
        "UPDATE m06_agents.knowledge_sets SET ingestion_run_id = NULL WHERE id = %s",
        (to_uuid(kset, "kset"),),
    )
    other = await kit.agent(owner, "Other")
    stranger = await kit.run_for(owner.tenant_id, agent_id=other, knowledge_set_id=missing_set())
    scoped = await kit.run_for(owner.tenant_id, agent_id=agent, knowledge_set_id=kset)
    for run in (stranger, scoped):
        assert await _code(kit.knowledge.write_chunks(run, kset, [_chunk(source)])) == (
            "auth.forbidden"
        )
        assert await _code(kit.knowledge.complete_set(run, kset, OK)) == "auth.forbidden"
    assert kit.set_row(kset).ingestion_run_id is None


# --- an ingestion run that ended without completing its set (section 4 *Consumed*) -----------


def _ended(kit: KnowledgeKit, kset: str, status: str, **change: object) -> Run:
    """The ``knowledge_ingestion`` system run started for ``kset``, as M9's ``get_run`` answers it
    once it ended with ``status``: its id is the run ``start_run`` answered, its input the
    ``IngestionInput`` M6 sent."""
    payload = next(p for p in kit.ingestion.started if p.knowledge_set_id == kset)
    run_id = str(change.pop("run_id", kit.ingestion.runs[kset].actor.id))
    started = kit.ingestion.runs[kset].actor
    return Run(
        id=run_id,
        kind="system",
        definition=DefinitionRef(
            kind="system",
            id=str(change.pop("agent_id", payload.agent_id)),
            version=1,
            system_task="knowledge_ingestion",
        ),
        status=status,  # type: ignore[arg-type]
        status_reason=None,
        failed_step=None,
        limit_hit=None,
        parent_run_id=None,
        root_run_id=run_id,
        awaited=False,
        trigger=None,
        started_by=started,
        test=False,
        summary_only=False,
        long_lived=False,
        untrusted_input_seen=False,
        input=change.pop("input", payload.model_dump(mode="json")),  # type: ignore[arg-type]
        output=None,
        data_kept=True,
        started_at=datetime.now(UTC),
        ended_at=datetime.now(UTC),
    )


async def _job_ends(kit: KnowledgeKit, tenant: str, run: Run) -> int:
    """The M6 run-end job, as the event worker's login under a ``job`` credential."""
    return await fail_unfinished_ingestion(kit.h.worker, await kit.h.context(tenant, "job"), run)


@pytest.mark.parametrize(
    ("status", "reason"),
    [
        ("failed", "ingestion_run_failed"),
        ("cancelled", "ingestion_run_cancelled"),
        ("timed_out", "ingestion_run_timed_out"),
        ("succeeded", "ingestion_not_completed"),
    ],
)
async def test_an_ingestion_run_that_ended_without_completing_fails_its_set(
    kit: KnowledgeKit, status: str, reason: str
) -> None:
    owner = await kit.owner()
    agent = await kit.agent(owner)
    source = await kit.add_text(owner, agent, "never completed")
    kset = kit.set_of(agent)
    assert kset is not None
    run = kit.ingestion.runs[kset]
    await kit.knowledge.write_chunks(run, kset, [_chunk(source)])
    assert await _job_ends(kit, "t1", _ended(kit, kset, status)) == 1
    row = kit.set_row(kset)
    assert (row.status, row.reason_code) == ("failed", reason)
    assert _events(kit, "agents.knowledge_set.failed")[-1] == {
        "agent_id": agent,
        "knowledge_set_id": kset,
        "reason_code": reason,
    }
    shown = await kit.knowledge.get_agent_knowledge(owner, agent)
    assert shown.status == "failed"
    assert [(s.id, s.status) for s in shown.sources] == [(source, "failed")]
    # Finished: the run's late write is refused, and a second delivery of the event does nothing.
    assert await _code(kit.knowledge.write_chunks(run, kset, [_chunk(source, 1)])) == (
        "knowledge.set_immutable"
    )
    assert await _job_ends(kit, "t1", _ended(kit, kset, status)) == 0
    assert len(_events(kit, "agents.knowledge_set.failed")) == 1


async def test_the_run_end_job_leaves_a_completed_set_and_another_runs_set_alone(
    kit: KnowledgeKit,
) -> None:
    owner = await kit.owner()
    _, done, _ = await kit.ready_set(owner, ["completed before the run ended"])
    assert await _job_ends(kit, "t1", _ended(kit, done, "succeeded")) == 0
    assert kit.set_row(done).status == "ready"
    agent = await kit.agent(owner, "Building")
    await kit.add_text(owner, agent, "still building")
    building = kit.set_of(agent)
    assert building is not None
    # A run that is not the one recorded, though its input names the set.
    assert await _job_ends(kit, "t1", _ended(kit, building, "failed", run_id=new_id("run"))) == 0
    # The same run read in another tenant's job: the wall shows it no set.
    assert await _job_ends(kit, "t2", _ended(kit, building, "failed")) == 0
    # A run M6 did not start for knowledge: not an ingestion run.
    other = _ended(kit, building, "failed").model_copy(
        update={"definition": DefinitionRef(kind="agent", id=agent, version=1)}
    )
    assert await _job_ends(kit, "t1", other) == 0
    assert kit.set_row(building).status == "building"
    assert _events(kit, "agents.knowledge_set.failed") == []


async def test_a_set_whose_starter_died_after_start_run_fails_when_its_run_ends(
    kit: KnowledgeKit,
) -> None:
    """``_start`` records the run under the set's row lock; a set still naming no run once the
    job holds that lock lost its starter after M9 created the run, and that run's end fails it.
    A run whose definition names another agent does not."""
    owner = await kit.owner()
    agent = await kit.agent(owner)
    await kit.add_text(owner, agent, "orphaned")
    kset = kit.set_of(agent)
    assert kset is not None
    kit.h.su.execute(
        "UPDATE m06_agents.knowledge_sets SET ingestion_run_id = NULL WHERE id = %s",
        (to_uuid(kset, "kset"),),
    )
    stranger = await kit.agent(owner, "Stranger")
    assert await _job_ends(kit, "t1", _ended(kit, kset, "failed", agent_id=stranger)) == 0
    assert kit.set_row(kset).status == "building"
    assert await _job_ends(kit, "t1", _ended(kit, kset, "failed")) == 1
    assert kit.set_row(kset).status == "failed"


async def test_a_run_whose_input_was_not_kept_is_matched_by_its_recorded_run(
    kit: KnowledgeKit,
) -> None:
    owner = await kit.owner()
    agent = await kit.agent(owner)
    await kit.add_text(owner, agent, "summary only")
    kset = kit.set_of(agent)
    assert kset is not None
    stranger = await kit.agent(owner, "Stranger")
    await kit.add_text(owner, stranger, "a set naming another run")
    theirs = kit.set_of(stranger)
    assert theirs is not None
    assert await _job_ends(kit, "t1", _ended(kit, kset, "timed_out", input=None)) == 1
    assert kit.set_row(kset).reason_code == "ingestion_run_timed_out"
    assert kit.set_row(theirs).status == "building"


class _Subjects:
    def __init__(self, run_id: str) -> None:
        self.run_id = run_id

    async def job_subject(self, conn: object, job: object) -> str | None:
        return self.run_id


class _Runs:
    def __init__(self, run: Run) -> None:
        self.run = run

    async def get_run(self, ctx: object, run_id: str) -> Run:
        assert run_id == self.run.id
        return self.run


async def test_the_m06_consumer_queues_and_handles_an_ingestion_runs_end(
    kit: KnowledgeKit,
) -> None:
    """M9's reader hands a system run's end as run kind ``system``: M6's consumer queues a job
    for it (and for an agent's run), and the job's handler fails the unfinished set."""
    assert m06_run_id((1, "evt", "run.run.failed", None, "run_a", "system")) == "run_a"
    assert m06_run_id((1, "evt", "run.run.failed", None, "run_a", "agent")) == "run_a"
    assert m06_run_id((1, "evt", "run.run.failed", None, "run_a", "workflow")) is None
    assert m06_run_id((1, "evt", "run.run.failed", None)) is None
    owner = await kit.owner()
    agent = await kit.agent(owner)
    await kit.add_text(owner, agent, "through the handler")
    kset = kit.set_of(agent)
    assert kset is not None
    run = _ended(kit, kset, "cancelled")
    handler = TestRunEnded(kit.h.worker, _Subjects(run.id), _Runs(run))  # type: ignore[arg-type]
    job = await kit.h.context("t1", "job")
    assert await handler(job, uuid.uuid4()) == 1
    assert kit.set_row(kset).status == "failed"


# --- reuse across versions, and the mode at publish -----------------------------------------


async def _make_publishable(
    kit: KnowledgeKit, ctx: TenantContext, agent: str, **fields: object
) -> None:
    revision = (await kit.h.service.get_agent(ctx, agent)).revision
    await kit.h.service.update_agent_draft(
        ctx,
        agent,
        revision,
        AgentDraftChange(
            prompt="p",
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL),
            engine=EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
            **fields,  # type: ignore[arg-type]
        ),
    )


async def _publish(kit: KnowledgeKit, ctx: TenantContext, agent: str) -> Any:
    revision = (await kit.h.service.get_agent(ctx, agent)).revision
    return (await kit.h.service.publish_agent(ctx, agent, revision)).definition


async def test_unchanged_knowledge_reuses_set_across_versions(kit: KnowledgeKit) -> None:
    """Version 1 pins the set its sources built; the agent is stopped, only its prompt changes,
    and version 2 pins the very same set: no second set, no second ingestion run. A source
    change then builds a new set, which the next version pins."""
    owner = await kit.owner()
    agent = await kit.agent(owner)
    source = await kit.add_text(owner, agent, "the knowledge")
    kset = kit.set_of(agent)
    assert kset is not None
    await kit.ingest(kset, [(source, "the knowledge", 2)])
    await _make_publishable(kit, owner, agent)
    v1 = await _publish(kit, owner, agent)
    await kit.h.service.stop_agent(owner, agent)
    await kit.h.service.acquire_lock(owner, agent)
    revision = (await kit.h.service.get_agent(owner, agent)).revision
    await kit.h.service.update_agent_draft(owner, agent, revision, AgentDraftChange(prompt="v2"))
    v2 = await _publish(kit, owner, agent)
    assert (v1.knowledge_set_id, v2.knowledge_set_id) == (kset, kset)
    assert v2.configuration.prompt == "v2"
    assert [p.knowledge_set_id for p in kit.ingestion.started] == [kset]
    sets = kit.h.su.execute(
        "SELECT count(*) FROM m06_agents.knowledge_sets WHERE agent_id = %s",
        (to_uuid(agent, "agt"),),
    ).fetchone()
    assert sets is not None and sets[0] == 1
    # The control: a changed source list builds a new set, and the next version pins that one.
    await kit.h.service.stop_agent(owner, agent)
    await kit.h.service.acquire_lock(owner, agent)
    added = await kit.add_text(owner, agent, "more knowledge")
    rebuilt = kit.set_of(agent)
    assert rebuilt not in (None, kset)
    await kit.ingest(rebuilt, [(source, "the knowledge", 2), (added, "more knowledge", 2)])
    assert (await _publish(kit, owner, agent)).knowledge_set_id == rebuilt


@pytest.mark.parametrize(("fallback", "mode"), [(False, "prompt"), (True, "indexed")])
async def test_knowledge_mode_uses_smallest_window_of_pinned_and_fallback_models(
    kit: KnowledgeKit, fallback: bool, mode: str
) -> None:
    """ADR 0005 rule 1: min(20,000, 25 % of the smallest window of the pinned **and fallback**
    models). The pinned model's 8,192-token window allows 2,048 tokens in the prompt; a fallback
    with a 4,096-token window allows 1,024. A 1,500-token set goes in the prompt with the pinned
    model alone, and is searched once the smaller fallback is pinned beside it."""
    kit.h.models.add(STUB_PROVIDER, "stub-small", context_window=4_096)
    owner = await kit.owner()
    agent, kset, _ = await kit.ready_set(owner, ["fifteen hundred tokens"], tokens=1_500)
    extra: dict[str, object] = {}
    if fallback:
        extra["fallback"] = [AgentModelChoice(provider_id=STUB_PROVIDER, model_name="stub-small")]
    await _make_publishable(kit, owner, agent, **extra)
    frozen = await _publish(kit, owner, agent)
    assert (frozen.knowledge_set_id, frozen.knowledge_mode) == (kset, mode)


#: What the knowledge path may import: the standard library, the kernel, the database driver and
#: the request models. Any other import is a client of some other service.
_KNOWLEDGE_IMPORTS = {"oaf_kernel", "oaf_api", "pydantic", "sqlalchemy"}


async def test_small_knowledge_goes_into_the_prompt_with_no_extra_service(
    kit: KnowledgeKit, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A 3,000-token text source, with no embedding model set: ingested as text alone, its set
    is ``prompt`` at publish against a large window (ADR 0005 rule 1), nothing is searched to
    publish it, and the knowledge path needs nothing but Postgres -- its modules import no client
    of any other service (the in-repository half of "the compose stack runs no service beyond
    Postgres"; the stack itself is the glue repository's)."""
    searched: list[object] = []

    async def no_search(*args: object, **kwargs: object) -> None:
        searched.append(args)
        raise AssertionError("a prompt-mode set is never searched")

    monkeypatch.setattr(PostgresKnowledge, "search", no_search)
    kit.h.models.add(STUB_PROVIDER, "stub-large", context_window=128_000)
    owner = await kit.owner()
    agent, kset, _ = await kit.ready_set(owner, ["a three thousand token source"], tokens=3_000)
    row = kit.set_row(kset)
    assert (row.mode, row.token_count, row.embedding_model) == ("prompt", 3_000, None)
    await _make_publishable(kit, owner, agent)
    revision = (await kit.h.service.get_agent(owner, agent)).revision
    await kit.h.service.update_agent_draft(
        owner,
        agent,
        revision,
        AgentDraftChange(
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name="stub-large")
        ),
    )
    frozen = await _publish(kit, owner, agent)
    assert (frozen.knowledge_set_id, frozen.knowledge_mode) == (kset, "prompt")
    assert searched == []
    # The control for the mode: the harness's own 8,192-token model would search the same set.
    other, small, _ = await kit.ready_set(owner, ["the same size"], tokens=3_000)
    await _make_publishable(kit, owner, other)
    assert (await _publish(kit, owner, other)).knowledge_mode == "indexed"
    for module in (knowledge_module, search_module):
        tree = ast.parse(Path(module.__file__ or "").read_text())
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots |= {alias.name.split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                roots.add((node.module or "").split(".")[0])
        foreign = {r for r in roots if r not in sys.stdlib_module_names} - _KNOWLEDGE_IMPORTS
        assert foreign == set(), (module.__name__, foreign)


async def test_a_source_shows_the_pdf_pages_its_set_could_not_read(kit: KnowledgeKit) -> None:
    """oaf-box#32: the pages ingestion names are kept on their source and shown with it; a source
    named nowhere shows none, and the next ready set replaces what an earlier one said."""
    owner = await kit.owner()
    agent = await kit.agent(owner)
    scanned = await kit.add_text(owner, agent, "typed page")
    plain = await kit.add_text(owner, agent, "all typed")
    kset = kit.set_of(agent)
    assert kset is not None
    run = kit.ingestion.runs[kset]
    await kit.knowledge.write_chunks(run, kset, [_chunk(scanned, 0), _chunk(plain, 1)])
    await kit.knowledge.complete_set(
        run,
        kset,
        CompleteKnowledgeSetRequest(
            ok=True,
            token_count=6,
            pages_without_text=[SourcePagesWithoutText(source_id=scanned, pages=[2, 5])],
        ),
    )
    shown = await kit.knowledge.get_agent_knowledge(owner, agent)
    assert {s.id: s.pages_without_text for s in shown.sources} == {scanned: [2, 5], plain: []}
    dumped = shown.model_dump(mode="json")
    assert [s["pages_without_text"] for s in dumped["sources"]] == [[2, 5], []]

    await kit.knowledge.remove_knowledge_source(owner, agent, plain)
    newer = kit.set_of(agent)
    assert newer is not None and newer != kset
    await kit.ingest(newer, [(scanned, "typed page", 2)])
    again = await kit.knowledge.get_agent_knowledge(owner, agent)
    assert [s.pages_without_text for s in again.sources] == [[]]


async def test_pages_are_refused_for_a_source_the_set_was_not_built_from(
    kit: KnowledgeKit,
) -> None:
    owner = await kit.owner()
    await kit.ready_set(owner, ["a"], tokens=1)
    other = await kit.agent(owner, "Other")
    stranger = await kit.add_text(owner, other, "not this set")
    building = kit.set_of(other)
    assert building is not None
    run = kit.ingestion.runs[building]
    await kit.knowledge.write_chunks(run, building, [_chunk(stranger)])
    for source_id in (new_id("ksrc"), "not-an-id"):
        outcome = CompleteKnowledgeSetRequest(
            ok=True,
            token_count=3,
            pages_without_text=[SourcePagesWithoutText(source_id=source_id, pages=[1])],
        )
        assert await _code(kit.knowledge.complete_set(run, building, outcome)) == (
            "request.validation"
        )
    assert kit.set_row(building).status == "building"


@pytest.mark.parametrize(
    "body",
    [
        {"ok": True, "pages_without_text": [{"source_id": "ksrc_1", "pages": [2, 1]}]},
        {"ok": True, "pages_without_text": [{"source_id": "ksrc_1", "pages": []}]},
        {"ok": True, "pages_without_text": [{"source_id": "ksrc_1", "pages": [0]}]},
        {"ok": True, "pages_without_text": [{"source_id": "ksrc_1", "pages": [2**31]}]},
        {
            "ok": False,
            "reason_code": "no_text",
            "pages_without_text": [{"source_id": "ksrc_1", "pages": [1]}],
        },
        {
            "ok": True,
            "pages_without_text": [
                {"source_id": "ksrc_1", "pages": [1]},
                {"source_id": "ksrc_1", "pages": [2]},
            ],
        },
    ],
)
def test_the_pages_a_completion_names_must_be_page_numbers(body: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        CompleteKnowledgeSetRequest.model_validate(body)
