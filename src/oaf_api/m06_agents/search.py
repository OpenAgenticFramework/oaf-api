# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``searchKnowledge``'s retrieval (ADR 0005 rules 3-6), over one set of one tenant.

**Full text always.** Each chunk's ``tsv`` was built with its source's language configuration
(``english``, ``spanish`` or ``simple``), recorded on the set when the set was built, and the query
is parsed with that same configuration, per source, by ``websearch_to_tsquery``. So a Spanish source
is matched by a Spanish-stemmed query and an English one by an English-stemmed one, inside one
search, and no source is matched through a configuration its index was not built with. Passages
with every word of the query come first, then, when those do not fill ``top_k``, passages with some
of its words: an agent searches with a person's whole message, which no passage holds in full
(oaf-api#104).

**A small set whole, for a run** (rule 1: small knowledge goes into the prompt). When a run searches
a set that fits ``top_k`` and ``token_budget``, what the words did not find is added after what they
did. A person's search in the test panel still shows only what matched.

**Vectors when the set has them and the query's model matches.** A set records the one embedding
model and dimension its chunks were embedded with; a query vector of any other dimension came from
another model (the only fact about the query's model this API carries), and vectors from different
models are not comparable, so it is refused (``knowledge.vector_model_mismatch``) rather than
silently ignored. A set with no embeddings is searched by text and says so (``no_embedding_model``);
an embedded set searched with no query vector -- the engine could not embed the query -- says that
(``embedding_model_unavailable``).

**The vector list: an HNSW index per dimension, exact below 10,000 chunks** (rule 5, as ruled on
oaf-api#49 after exact search measured 353-383 ms p95 at 100,000 chunks). Embedding models are
tenant data, so no migration can name one; ``0014_knowledge_hnsw`` builds one partial expression
index per dimension in ``INDEXED_DIMENSIONS`` instead (``(embedding::halfvec(D))
halfvec_cosine_ops WHERE vector_dims(embedding) = D``), and a set of one of those dimensions with
at least ``EXACT_BELOW`` chunks is searched through it, with pgvector's iterative scan
(``hnsw.iterative_scan = relaxed_order``) so the tenant and set filters still fill the list, then
re-sorted by exact distance. Approximate means a near neighbour may be missed: recall@10 against
exact search is measured beside the latency (``measurements/knowledge_latency.py``). A scan that
still comes back short of the list's depth (it stopped at ``hnsw.max_scan_tuples`` among other
sets' rows) is answered by the exact list instead, so the index never shortens an answer. A
smaller set, or a dimension with no index, is searched exactly (``<=>`` over the set's rows alone),
which at that size is what the planner would choose anyway.

**Fused by reciprocal rank fusion** (k = 60): a chunk scores ``sum(1 / (60 + rank))`` over the
lists it appears in, rank counted from 1. Then the result is cut to ``top_k`` chunks and to
``token_budget`` tokens, in that order, stopping at the first chunk that would not fit.

**Every read names the tenant as well as the set**, on top of the wall the transaction is scoped
by: the set id came from the caller, and the tenant predicate costs nothing.
"""

import math
import uuid
from collections.abc import Sequence
from dataclasses import dataclass

from oaf_kernel.contracts.m06_agents import SearchChunk, SearchResult, TextOnlyReason
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid
from sqlalchemy import TextClause, text
from sqlalchemy.ext.asyncio import AsyncConnection

__all__ = [
    "EXACT_BELOW",
    "INDEXED_DIMENSIONS",
    "RRF_K",
    "Ranked",
    "cut",
    "fuse",
    "nearest",
    "search_set",
    "vector_literal",
]

SCHEMA = "m06_agents"
#: ADR 0005 rule 6: the reciprocal rank fusion constant.
RRF_K = 60
#: How deep each list is read before fusion: deep enough that a chunk ranked well by one list and
#: middling by the other still meets itself, bounded so a search reads a fixed number of rows.
MIN_DEPTH = 50
MAX_DEPTH = 500
#: ADR 0005 rule 5: the embedding dimensions ``0014_knowledge_hnsw`` builds an HNSW index for, one
#: partial index each: those of the models M4's catalogue ships (768, 1024, 1536, 3072) and the
#: two common smaller ones. Another dimension is searched exactly. Changing this tuple is a
#: migration: the index of a new dimension does not exist until one creates it.
INDEXED_DIMENSIONS: tuple[int, ...] = (384, 512, 768, 1024, 1536, 3072)
#: A set with fewer chunks than this is searched exactly (the ruling's "about 10,000").
EXACT_BELOW = 10_000
#: The HNSW candidate list per search (``hnsw.ef_search``): at least this, and at least the list's
#: depth. Chosen by the recall measurement (``measurements/results/knowledge-hnsw-*.txt``).
EF_SEARCH = 200


@dataclass(frozen=True)
class Ranked:
    """One chunk as a list returned it."""

    source_id: uuid.UUID
    chunk_no: int
    text: str
    tokens: int
    source_name: str

    @property
    def key(self) -> tuple[uuid.UUID, int]:
        return (self.source_id, self.chunk_no)


def fuse(lists: Sequence[Sequence[Ranked]]) -> list[Ranked]:
    """Reciprocal rank fusion of ``lists`` (rule 6). Ties go to the chunk ranked best in any list,
    then to the earlier list, then to source and chunk order, so the answer is deterministic."""
    scores: dict[tuple[uuid.UUID, int], float] = {}
    best: dict[tuple[uuid.UUID, int], tuple[int, int]] = {}
    chunks: dict[tuple[uuid.UUID, int], Ranked] = {}
    for which, ranking in enumerate(lists):
        for place, chunk in enumerate(ranking):
            key = chunk.key
            scores[key] = scores.get(key, 0.0) + 1.0 / (RRF_K + place + 1)
            best[key] = min(best.get(key, (place, which)), (place, which))
            chunks.setdefault(key, chunk)
    order = sorted(scores, key=lambda k: (-scores[k], best[k], k[0].hex, k[1]))
    return [chunks[k] for k in order]


def cut(ranked: Sequence[Ranked], top_k: int, token_budget: int) -> list[Ranked]:
    """At most ``top_k`` chunks and ``token_budget`` tokens, stopping at the first that would not
    fit: a later, smaller chunk is not promoted over a better one that did not fit."""
    chosen: list[Ranked] = []
    spent = 0
    for chunk in ranked:
        if len(chosen) >= top_k or spent + chunk.tokens > token_budget:
            break
        spent += chunk.tokens
        chosen.append(chunk)
    return chosen


def vector_literal(vector: Sequence[float]) -> str:
    """pgvector's text form. Every value is finite (``request.validation`` otherwise): a NaN or an
    infinity has no distance to anything, and pgvector refuses it with an error, not a miss."""
    if not all(math.isfinite(v) for v in vector):
        raise ApiError("request.validation", status=400, details={"field": "query_vector"})
    return "[" + ",".join(repr(float(v)) for v in vector) + "]"


_COLUMNS = "c.source_id, c.chunk_no, c.text, c.tokens, ss.source_name"
_FROM = (
    f"FROM {SCHEMA}.knowledge_chunks c "
    f"JOIN {SCHEMA}.knowledge_set_sources ss ON ss.tenant_id = c.tenant_id "
    "AND ss.knowledge_set_id = c.knowledge_set_id AND ss.source_id = c.source_id "
)
_TEXT = text(
    f"SELECT {_COLUMNS} {_FROM}"
    "CROSS JOIN LATERAL (SELECT websearch_to_tsquery(CAST(ss.language AS regconfig), :q) AS q) w "
    "WHERE c.tenant_id = :t AND c.knowledge_set_id = :k AND c.tsv @@ w.q "
    "ORDER BY ts_rank_cd(c.tsv, w.q) DESC, c.source_id, c.chunk_no LIMIT :depth"
)
# ``plainto_tsquery`` joins the words with ``&`` and quotes what a person typed, so the only bare
# ``&`` is its own. ``ts_rank`` and not ``ts_rank_cd``: it grows with how many words are there.
_ANY_WORD = text(
    f"SELECT {_COLUMNS} {_FROM}"
    "CROSS JOIN LATERAL (SELECT CAST(replace(CAST("
    "plainto_tsquery(CAST(ss.language AS regconfig), :q) AS text), ' & ', ' | ') AS tsquery) AS q"
    ") w WHERE c.tenant_id = :t AND c.knowledge_set_id = :k AND c.tsv @@ w.q "
    "ORDER BY ts_rank(c.tsv, w.q) DESC, c.source_id, c.chunk_no LIMIT :depth"
)
_ALL = text(
    f"SELECT {_COLUMNS} {_FROM}"
    "WHERE c.tenant_id = :t AND c.knowledge_set_id = :k "
    "ORDER BY c.source_id, c.chunk_no LIMIT :depth"
)
_VECTOR = text(
    f"SELECT {_COLUMNS} {_FROM}"
    "WHERE c.tenant_id = :t AND c.knowledge_set_id = :k AND c.embedding IS NOT NULL "
    "ORDER BY c.embedding <=> CAST(:v AS halfvec), c.source_id, c.chunk_no LIMIT :depth"
)


def _approximate(dimension: int) -> TextClause:
    """The vector list through the HNSW index of ``dimension``: the index's own expression and
    predicate, so the planner can use it, then re-sorted by distance (``relaxed_order`` hands
    back rows only roughly in order). ``dimension`` is one of ``INDEXED_DIMENSIONS``, never a
    caller's value."""
    if dimension not in INDEXED_DIMENSIONS:
        raise ValueError(f"no HNSW index for dimension {dimension}")
    cast = f"halfvec({dimension})"
    return text(
        "WITH nearest AS MATERIALIZED ("
        "SELECT c.tenant_id, c.knowledge_set_id, c.source_id, c.chunk_no, c.text, c.tokens, "
        f"CAST(c.embedding AS {cast}) <=> CAST(:v AS {cast}) AS distance "
        f"FROM {SCHEMA}.knowledge_chunks c "
        "WHERE c.tenant_id = :t AND c.knowledge_set_id = :k "
        f"AND vector_dims(c.embedding) = {dimension} "
        "ORDER BY distance LIMIT :depth) "
        "SELECT c.source_id, c.chunk_no, c.text, c.tokens, ss.source_name FROM nearest c "
        f"JOIN {SCHEMA}.knowledge_set_sources ss ON ss.tenant_id = c.tenant_id "
        "AND ss.knowledge_set_id = c.knowledge_set_id AND ss.source_id = c.source_id "
        "ORDER BY c.distance, c.source_id, c.chunk_no"
    )


_APPROXIMATE = {d: _approximate(d) for d in INDEXED_DIMENSIONS}
# Whether the set has at least EXACT_BELOW chunks, reading at most that many index entries.
_LARGE = text(
    f"SELECT count(*) FROM (SELECT 1 FROM {SCHEMA}.knowledge_chunks "
    "WHERE tenant_id = :t AND knowledge_set_id = :k LIMIT :n) x"
)
# Transaction-local (``SET LOCAL``): the iterative scan and the candidate list end with the
# search's transaction. ``SET`` takes no bind parameter, so ``ef_search`` is formatted from an
# ``int`` this module computes, never from input text.
_ITERATIVE_SCAN = text("SET LOCAL hnsw.iterative_scan = relaxed_order")


def _ef_search(ef: int) -> TextClause:
    return text(f"SET LOCAL hnsw.ef_search = {int(ef)}")


def _rows(found: Sequence[object]) -> list[Ranked]:
    return [
        Ranked(
            source_id=r.source_id,  # type: ignore[attr-defined]
            chunk_no=int(r.chunk_no),  # type: ignore[attr-defined]
            text=str(r.text),  # type: ignore[attr-defined]
            tokens=int(r.tokens),  # type: ignore[attr-defined]
            source_name=str(r.source_name),  # type: ignore[attr-defined]
        )
        for r in found
    ]


async def nearest(
    conn: AsyncConnection,
    *,
    tenant: uuid.UUID,
    knowledge_set: uuid.UUID,
    dimension: int,
    literal: str,
    depth: int,
    exact: bool = False,
) -> list[Ranked]:
    """The vector list: the ``depth`` chunks of the set nearest ``literal`` (a query vector of
    the set's ``dimension``). Through the HNSW index when the dimension has one and the set is
    large, exactly otherwise, or when ``exact`` (the measurement's baseline)."""
    params = {"t": tenant, "k": knowledge_set, "depth": depth, "v": literal}
    if not exact and dimension in INDEXED_DIMENSIONS:
        large = (await conn.execute(_LARGE, {**params, "n": EXACT_BELOW})).scalar_one()
        if large >= EXACT_BELOW:
            await conn.execute(_ITERATIVE_SCAN)
            await conn.execute(_ef_search(max(EF_SEARCH, depth)))
            found = _rows((await conn.execute(_APPROXIMATE[dimension], params)).all())
            # Every chunk of a ready embedded set is embedded (``complete_set``), so a large set
            # always has ``depth`` of them: a shorter list is a scan that stopped early.
            if len(found) >= depth:
                return found
    return _rows((await conn.execute(_VECTOR, params)).all())


def _with(first: list[Ranked], rest: list[Ranked]) -> list[Ranked]:
    """``first``, then what ``rest`` adds to it."""
    known = {chunk.key for chunk in first}
    return [*first, *(chunk for chunk in rest if chunk.key not in known)]


async def search_set(
    conn: AsyncConnection,
    *,
    tenant: uuid.UUID,
    knowledge_set: uuid.UUID,
    embedding_dimension: int | None,
    query: str,
    query_vector: Sequence[float] | None,
    top_k: int,
    token_budget: int,
    whole_if_small: bool = False,
) -> SearchResult:
    """Search one **ready** set the caller has already been admitted to (the caller checks the
    set's status and who may search it; this only retrieves). ``whole_if_small``: a set that fits
    ``top_k`` and ``token_budget`` comes back whole."""
    embedded = embedding_dimension is not None
    if embedded and query_vector is not None and len(query_vector) != embedding_dimension:
        raise ApiError("knowledge.vector_model_mismatch", status=400)
    depth = min(MAX_DEPTH, max(MIN_DEPTH, top_k * 4))
    params = {"t": tenant, "k": knowledge_set, "depth": depth}
    by_text = _rows((await conn.execute(_TEXT, {**params, "q": query})).all())
    if len(by_text) < top_k:
        by_text = _with(
            by_text, _rows((await conn.execute(_ANY_WORD, {**params, "q": query})).all())
        )
    reason: TextOnlyReason | None
    if embedded and query_vector is not None:
        assert embedding_dimension is not None
        by_vector = await nearest(
            conn,
            tenant=tenant,
            knowledge_set=knowledge_set,
            dimension=embedding_dimension,
            literal=vector_literal(query_vector),
            depth=depth,
        )
        ranked = fuse([by_text, by_vector])
        reason = None
    else:
        ranked = list(by_text)
        reason = "embedding_model_unavailable" if embedded else "no_embedding_model"
    if whole_if_small:
        # One more than fits, so a longer set is seen without reading it.
        every = _rows((await conn.execute(_ALL, {**params, "depth": top_k + 1})).all())
        if len(every) <= top_k and sum(chunk.tokens for chunk in every) <= token_budget:
            ranked = _with(ranked, every)
    return SearchResult(
        chunks=tuple(
            SearchChunk(
                source_id=from_uuid(c.source_id, "ksrc"),
                source_name=c.source_name,
                chunk_no=c.chunk_no,
                text=c.text,
                tokens=c.tokens,
            )
            for c in cut(ranked, top_k, token_budget)
        ),
        text_only=reason is not None,
        reason=reason,
    )
