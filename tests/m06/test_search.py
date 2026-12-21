# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``searchKnowledge`` over the real M6 (oaf-api#49; ADR 0005 rules 3-6; ruling R13): full text
always, with the source's language; vectors when the set has them and the query's model matches;
reciprocal rank fusion; ``top_k`` and ``token_budget``; and who may search which set."""

import uuid
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from oaf_api.m06_agents import search as search_module
from oaf_api.m06_agents.knowledge import CompleteKnowledgeSetRequest
from oaf_api.m06_agents.search import RRF_K, Ranked, cut, fuse
from tests.m06.harness import RealAgentsHarness
from tests.m06.knowledge_support import KnowledgeKit, missing_set


async def _code(awaitable: object) -> str | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


@pytest.fixture
def kit(harness: RealAgentsHarness) -> KnowledgeKit:
    return KnowledgeKit(harness)


# --- the pure parts ---------------------------------------------------------------------------


def _r(name: str, tokens: int = 1) -> Ranked:
    return Ranked(
        source_id=uuid.UUID(int=ord(name)), chunk_no=0, text=name, tokens=tokens, source_name=name
    )


def test_fusion_scores_each_list_by_reciprocal_rank() -> None:
    a, b, c = _r("a"), _r("b"), _r("c")
    # b: 1/61 + 1/63; c: 1/62 + 1/62; a: 1/61 alone.
    fused = fuse([[b, c], [a, c, b]])
    assert [x.text for x in fused] == ["b", "c", "a"]
    assert 1 / (RRF_K + 1) + 1 / (RRF_K + 3) > 2 / (RRF_K + 2) > 1 / (RRF_K + 1)


def test_cut_stops_at_top_k_and_at_the_first_chunk_over_budget() -> None:
    chunks = [_r("a", 30), _r("b", 30), _r("c", 5), _r("d", 5)]
    assert [x.text for x in cut(chunks, 2, 4000)] == ["a", "b"]
    assert [x.text for x in cut(chunks, 8, 60)] == ["a", "b"]  # c would fit; it is not promoted
    assert [x.text for x in cut(chunks, 8, 59)] == ["a"]
    assert cut(chunks, 8, 29) == []


# --- text, vectors, fusion --------------------------------------------------------------------


async def test_search_without_embeddings_is_text_only_and_says_so(kit: KnowledgeKit) -> None:
    owner = await kit.owner()
    texts = [f"shipping rule {n}" for n in range(4)] + ["unrelated"]
    _, kset, _ = await kit.ready_set(owner, texts, tokens=30)
    found = await kit.knowledge.search(owner, kset, "Shipping", None, 8, 4000)
    assert found.text_only is True and found.reason == "no_embedding_model"
    assert len(found.chunks) == 4 and all("shipping" in c.text for c in found.chunks)
    assert len((await kit.knowledge.search(owner, kset, "shipping", None, 2, 4000)).chunks) == 2
    assert len((await kit.knowledge.search(owner, kset, "shipping", None, 8, 60)).chunks) == 2
    # A vector is ignored, and said to be, when the set has no embeddings.
    ignored = await kit.knowledge.search(owner, kset, "shipping", [0.1, 0.2], 8, 4000)
    assert ignored.text_only is True and ignored.reason == "no_embedding_model"
    # The negative control: a query that must miss.
    assert (await kit.knowledge.search(owner, kset, "refund", None, 8, 4000)).chunks == ()
    # Each chunk names its source.
    assert {c.source_name for c in found.chunks} == set(texts[:4])


async def test_a_whole_question_finds_the_passages_that_hold_some_of_it(
    kit: KnowledgeKit,
) -> None:
    owner = await kit.owner()
    entries = [
        ("Gift cards cannot be returned.", "english"),
        ("Opened items get store credit, minus a restocking fee.", "english"),
        ("We are closed on Sunday.", "english"),
        ("The fee for an opened item is 12%.", "english"),
    ]
    _, kset, _ = await kit.ready_set(owner, entries)

    async def found(query: str) -> list[str]:
        return [
            c.text for c in (await kit.knowledge.search(owner, kset, query, None, 8, 4000)).chunks
        ]

    # A passage with every word is enough on its own, and the operators still work.
    assert await found("12 fee") == [entries[3][0]]
    assert await found("fee -12") == [entries[1][0]]
    asked = await found("I opened the box, so what is the restocking fee you keep?")
    assert asked == [entries[1][0], entries[3][0]]
    # What a person types is words, never operators.
    assert set(await found("sunday & !fee | (x:*")) == {e[0] for e in entries[1:]}
    assert await found("the of and") == []


async def test_a_run_gets_a_small_set_whole_and_a_person_only_the_matches(
    kit: KnowledgeKit,
) -> None:
    owner = await kit.owner()
    texts = ["opened items get credit", "cards are final", "returns go to Reno"]
    agent, kset, _ = await kit.ready_set(owner, texts, tokens=30)
    run = await kit.run_for(
        owner.tenant_id, agent_id=agent, knowledge_set_id=kset, version_ref=f"agent:{agent}:1"
    )

    async def found(ctx: Any, top_k: int, budget: int) -> list[str]:
        result = await kit.knowledge.search(ctx, kset, "cards", None, top_k, budget)
        return [c.text for c in result.chunks]

    whole = await found(run, 3, 90)
    assert whole[0] == texts[1] and sorted(whole) == sorted(texts)
    # A set over either limit is searched.
    assert await found(run, 2, 90) == await found(run, 3, 89) == [texts[1]]
    assert await found(owner, 3, 90) == [texts[1]]


async def test_search_refuses_vector_from_another_model(kit: KnowledgeKit) -> None:
    owner = await kit.owner()
    _, kset, _ = await kit.ready_set(
        owner, [("embedded text", "simple", [1.0, 0.0, 0.0])], model="embed-3"
    )
    assert await _code(kit.knowledge.search(owner, kset, "embedded", [1.0, 0.0], 8, 4000)) == (
        "knowledge.vector_model_mismatch"
    )
    fused = await kit.knowledge.search(owner, kset, "embedded", [1.0, 0.0, 0.0], 8, 4000)
    assert fused.text_only is False and fused.reason is None
    assert [c.text for c in fused.chunks] == ["embedded text"]


async def test_embedded_set_searched_without_a_vector_says_the_model_was_unavailable(
    kit: KnowledgeKit,
) -> None:
    owner = await kit.owner()
    _, kset, _ = await kit.ready_set(
        owner, [("embedded text", "simple", [0.0, 1.0])], model="embed-3"
    )
    found = await kit.knowledge.search(owner, kset, "embedded", None, 8, 4000)
    assert (found.text_only, found.reason) == (True, "embedding_model_unavailable")
    assert [c.text for c in found.chunks] == ["embedded text"]


async def test_rrf_orders_by_both_lists(kit: KnowledgeKit) -> None:
    """Text ranks B over C and misses A; vectors rank A, then C, then B. Fused, B and C (both
    lists) come before A (one list), and B before C: neither list alone gives that order."""
    owner = await kit.owner()
    entries = [
        ("an unrelated note about weather", "english", [1.0, 0.0]),  # A: vector best
        ("refund refund refund policy", "english", [0.0, 1.0]),  # B: text best, vector worst
        ("the refund window", "english", [0.8, 0.6]),  # C: second in both
    ]
    _, kset, _ = await kit.ready_set(owner, entries, model="embed-3")
    texts = [e[0] for e in entries]
    by_text = await kit.knowledge.search(owner, kset, "refund", None, 8, 4000)
    assert [c.text for c in by_text.chunks] == [texts[1], texts[2]]
    fused = await kit.knowledge.search(owner, kset, "refund", [1.0, 0.0], 8, 4000)
    assert fused.text_only is False
    assert [c.text for c in fused.chunks] == [texts[1], texts[2], texts[0]]


async def test_spanish_source_matches_spanish_stemmed_query(kit: KnowledgeKit) -> None:
    owner = await kit.owner()
    sentence = "Los gatos corren por el jardín"
    _, kset, _ = await kit.ready_set(owner, [(sentence, "spanish")])
    found = await kit.knowledge.search(owner, kset, "gato corriendo", None, 8, 4000)
    assert [c.text for c in found.chunks] == [sentence]
    # The control: the same text indexed with ``simple`` does not stem, so the same query misses.
    _, plain, _ = await kit.ready_set(owner, [(sentence, "simple")])
    assert (await kit.knowledge.search(owner, plain, "gato corriendo", None, 8, 4000)).chunks == ()


async def test_a_building_set_is_not_searchable(kit: KnowledgeKit) -> None:
    owner = await kit.owner()
    agent = await kit.agent(owner)
    await kit.add_text(owner, agent, "not yet")
    kset = kit.set_of(agent)
    assert await _code(kit.knowledge.search(owner, kset, "yet", None, 8, 4000)) == (  # type: ignore[arg-type]
        "knowledge.set_not_found"
    )


# --- who may search which set (R13) -----------------------------------------------------------


async def test_run_credential_search_limited_to_its_pinned_knowledge_set(
    kit: KnowledgeKit,
) -> None:
    owner = await kit.owner()
    mine, my_set, _ = await kit.ready_set(owner, ["refund policy is thirty days"])
    theirs, their_set, _ = await kit.ready_set(owner, ["refund policy is secret"])
    run = await kit.run_for(
        owner.tenant_id, agent_id=mine, knowledge_set_id=my_set, version_ref=f"agent:{mine}:1"
    )
    found = await kit.knowledge.search(run, my_set, "refund", None, 8, 4000)
    assert [c.text for c in found.chunks] == ["refund policy is thirty days"]
    assert await _code(kit.knowledge.search(run, their_set, "refund", None, 8, 4000)) == (
        "auth.forbidden"
    )
    # A run whose scope pins no set reaches none, its own agent's included.
    bare = await kit.run_for(owner.tenant_id, agent_id=mine, version_ref=f"agent:{mine}:1")
    assert await _code(kit.knowledge.search(bare, my_set, "refund", None, 8, 4000)) == (
        "auth.forbidden"
    )
    assert theirs


async def test_session_search_needs_draft_access_to_the_sets_agent(kit: KnowledgeKit) -> None:
    """A person searches from the test panel, over the draft's sets: reading the agent is not
    enough, the person must be able to edit or test it."""
    owner = await kit.owner()
    agent, kset, _ = await kit.ready_set(owner, ["shared knowledge"])
    viewer = await kit.h.context("t1", "session", "viewer")
    builder = await kit.h.context("t1", "session", "builder")
    for person in (viewer, builder):
        assert await _code(kit.knowledge.search(person, kset, "knowledge", None, 8, 4000)) == (
            "auth.forbidden"
        )

    def share(person: TenantContext, actions: str) -> None:
        kit.h.su.execute(
            "INSERT INTO m01_identity.shares (tenant_id, target_kind, target_id, user_id, "
            f"actions) VALUES (%s, 'agent', %s, %s, ARRAY[{actions}])",
            (to_uuid(person.tenant_id, "ten"), agent, to_uuid(person.actor.id, "usr")),
        )

    share(viewer, "'agent.read'")
    assert await _code(kit.knowledge.search(viewer, kset, "knowledge", None, 8, 4000)) == (
        "auth.forbidden"
    )
    share(builder, "'agent.read', 'agent.test'")
    found = await kit.knowledge.search(builder, kset, "knowledge", None, 8, 4000)
    assert [c.text for c in found.chunks] == ["shared knowledge"]
    api_key = await kit.h.context("t1", "api_key", "admin")
    assert await _code(kit.knowledge.search(api_key, kset, "knowledge", None, 8, 4000)) == (
        "auth.credential_kind_not_accepted"
    )


async def test_search_never_reaches_another_tenants_set(kit: KnowledgeKit) -> None:
    """Text and vector search both run under the caller's tenant: another tenant's set is not
    found, by a session or by a run whose scope (as planted) names that set's id."""
    owner = await kit.owner("t1")
    _, kset, _ = await kit.ready_set(
        owner, [("secret refund text", "simple", [1.0, 0.0])], model="embed-3"
    )
    stranger = await kit.owner("t2")
    run = await kit.run_for(stranger.tenant_id, knowledge_set_id=kset)
    for ctx in (stranger, run):
        for vector in (None, [1.0, 0.0]):
            assert await _code(kit.knowledge.search(ctx, kset, "refund", vector, 8, 4000)) == (
                "knowledge.set_not_found"
            )
    for ctx in (stranger, run):
        assert await _code(kit.knowledge.search(ctx, missing_set(), "refund", None, 8, 4000)) == (
            "knowledge.set_not_found"
        )
    # The control: the owner's tenant finds it, by text and by vector.
    found = await kit.knowledge.search(owner, kset, "refund", [1.0, 0.0], 8, 4000)
    assert [c.text for c in found.chunks] == ["secret refund text"]


async def test_chunk_endpoints_never_reach_another_tenants_set(kit: KnowledgeKit) -> None:
    owner = await kit.owner("t1")
    agent = await kit.agent(owner)
    source = await kit.add_text(owner, agent, "theirs")
    kset = kit.set_of(agent)
    assert kset is not None
    stranger = await kit.owner("t2")
    run = await kit.run_for(stranger.tenant_id, knowledge_set_id=kset)
    from oaf_api.m06_agents.knowledge import CompleteKnowledgeSetRequest, KnowledgeChunkIn

    chunk = KnowledgeChunkIn(source_id=source, chunk_no=0, text="planted", tokens=1)
    assert await _code(kit.knowledge.write_chunks(run, kset, [chunk])) == (
        "knowledge.set_not_found"
    )
    done = CompleteKnowledgeSetRequest(ok=True)
    assert await _code(kit.knowledge.complete_set(run, kset, done)) == "knowledge.set_not_found"
    assert kit.set_row(kset).status == "building"
    count = kit.h.su.execute("SELECT count(*) FROM m06_agents.knowledge_chunks").fetchone()[0]
    assert count == 0


# --- the HNSW index per dimension (ADR 0005 rule 5, ruled on oaf-api#49) -------------------------

DIM = 384


def _point(n: int) -> list[float]:
    """Chunk ``n``'s vector: an 8-dimensional point mapped linearly into ``DIM`` dimensions (the
    measurement's low-rank shape), distinct for every ``n`` below 10,007."""
    z = [((n * 7919 + j * 104729) % 10007) / 10007 - 0.5 for j in range(8)]
    return [z[i % 8] * (0.5 + ((i * 7919) % 100) / 100.0) for i in range(DIM)]


async def _embedded_set(kit: KnowledgeKit, owner: Any, n: int) -> str:
    """A ready set of ``n`` chunks embedded at ``DIM`` dimensions, planted straight into the
    building set (its triggers admit a building set) and completed by its own ingestion run."""
    agent = await kit.agent(owner, f"Embedded {n}")
    await kit.add_text(owner, agent, "bulk")
    kset = kit.set_of(agent)
    assert kset is not None
    kit.h.su.execute(
        "INSERT INTO m06_agents.knowledge_chunks (tenant_id, knowledge_set_id, source_id, "
        "chunk_no, text, tokens, tsv, embedding, embedding_model) "
        "SELECT ss.tenant_id, ss.knowledge_set_id, ss.source_id, g, 'chunk ' || g, 1, "
        "to_tsvector('simple', 'chunk ' || g), "
        "(SELECT array_agg((((g * 7919 + (i %% 8) * 104729) %% 10007) / 10007.0 - 0.5) "
        "* (0.5 + ((i * 7919) %% 100) / 100.0) ORDER BY i) "
        f"FROM generate_series(0, {DIM - 1}) i)::halfvec, 'embed-3' "
        "FROM m06_agents.knowledge_set_sources ss, generate_series(0, %s - 1) g "
        "WHERE ss.knowledge_set_id = %s",
        (n, to_uuid(kset, "kset")),
    )
    # What autovacuum does after a bulk write: without statistics the planner thinks the table
    # holds a row or two and sorts them rather than reading an index.
    kit.h.su.execute("ANALYZE m06_agents.knowledge_chunks")
    done = await kit.knowledge.complete_set(
        kit.ingestion.runs[kset],
        kset,
        CompleteKnowledgeSetRequest(
            ok=True, token_count=n, embedding_model="embed-3", embedding_dimension=DIM
        ),
    )
    assert done.status == "ready"
    return kset


async def test_a_large_set_is_searched_through_the_hnsw_index_and_never_comes_back_short(
    kit: KnowledgeKit, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A set of ``EXACT_BELOW`` chunks at an indexed dimension is searched through that
    dimension's HNSW index: with the exact statement made to fail, the search still answers, and
    the chunk whose own vector is the query comes first. The statement's plan names the index.
    A smaller set is searched exactly (the same failing statement reaches it). And an index scan
    that comes back short of the list's depth is answered by the exact list, never a shorter one."""
    owner = await kit.owner()
    large = await _embedded_set(kit, owner, search_module.EXACT_BELOW)
    small = await _embedded_set(kit, owner, 100)
    query = _point(17)
    # The baseline: the exact list, every set counted small.
    monkeypatch.setattr(search_module, "EXACT_BELOW", 10**9)
    exact = await kit.knowledge.search(owner, large, "absent", query, 8, 4000)
    monkeypatch.undo()
    assert [c.text for c in exact.chunks][:1] == ["chunk 17"] and len(exact.chunks) == 8
    with kit.h.su.transaction():
        kit.h.su.execute("SET LOCAL hnsw.iterative_scan = relaxed_order")
        statement = search_module._APPROXIMATE[DIM].text  # noqa: SLF001
        for name in ("t", "k", "depth", "v"):
            statement = statement.replace(f":{name}", f"%({name})s")
        plan = kit.h.su.execute(
            "EXPLAIN " + statement,  # type: ignore[arg-type]
            {
                "t": to_uuid(owner.tenant_id, "ten"),
                "k": to_uuid(large, "kset"),
                "depth": 50,
                "v": "[" + ",".join(map(str, query)) + "]",
            },
        ).fetchall()
    assert any(f"knowledge_chunks_hnsw_{DIM}" in r[0] for r in plan), plan
    monkeypatch.setattr(search_module, "_VECTOR", text("SELECT 1 / 0"))
    through_index = await kit.knowledge.search(owner, large, "absent", query, 8, 4000)
    found = [c.text for c in through_index.chunks]
    # Approximate: the query's own chunk first, a full list, and most of the exact one.
    assert found[:1] == ["chunk 17"] and len(found) == 8
    assert len(set(found) & {c.text for c in exact.chunks}) >= 6
    with pytest.raises(DBAPIError, match="division by zero"):
        await kit.knowledge.search(owner, small, "absent", _point(3), 8, 4000)
    monkeypatch.undo()
    # An index scan that comes back short (as one stopped by ``hnsw.max_scan_tuples`` among other
    # sets' rows does) is answered by the exact list, never the shorter one.
    short = search_module._APPROXIMATE[DIM].text.replace("LIMIT :depth", "LIMIT least(:depth, 1)")
    assert short != search_module._APPROXIMATE[DIM].text
    monkeypatch.setitem(search_module._APPROXIMATE, DIM, text(short))
    held = await kit.knowledge.search(owner, large, "absent", query, 8, 4000)
    assert [c.text for c in held.chunks] == [c.text for c in exact.chunks]
