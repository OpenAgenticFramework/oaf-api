# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""ADR 0005 rule 5: knowledge search latency per set size, and the HNSW index's recall (oaf-api#49).

Builds a scratch database on the given server (pgvector 0.8 or later required), with
``m06_agents``'s ``knowledge_chunks`` and ``knowledge_set_sources`` as the migrations create them:
the GIN index on ``tsv``, and the HNSW partial expression index per dimension exactly as
``0014_knowledge_hnsw`` writes it (its own statements, imported, not a copy; ``--exact-only`` leaves
them out, which reproduces the first measurement). It loads one knowledge set of each requested
size per requested embedding dimension, beside a second set of the same size so the set filter has
rows to skip, and then calls ``oaf_api.m06_agents.search`` itself -- ``search_set``, the function
``searchKnowledge`` runs, and ``nearest`` for the vector list alone -- over ``--queries``
different queries:

* **text**: ``search_set`` with no query vector (the full-text list alone);
* **hybrid**: ``search_set`` with a query vector: the full-text list, the vector list (through the
  index when the set is large enough, ``search.EXACT_BELOW``), fused;
* **exact**: the same hybrid search with the vector list forced exact, for comparison;
* **recall@10**: of the 10 nearest chunks by exact distance, the share the vector list
  ``search_set`` used also returns in its first 10, averaged over the queries.

**Negative controls.** A text query whose words are in no chunk must return no row; and the recall
of each query's vector list scored against the exact list of the *opposite* vector (the chunks
farthest from the query) must stay under 0.5 -- a recall computation that scored any list as a
match would otherwise report a perfect index. Either
failing prints ``CONTROL FAILED`` and exits 1. For a set searched through the index, the plan of
the vector statement must name that dimension's HNSW index (``PLAN FAILED`` otherwise), so a
latency measured on a sequential scan is never reported as the index's.

Prints one line per (size, dimension), then one verdict line against ADR 0005's 200 ms hybrid p95
at 100,000 chunks and the ruling's 0.95 recall@10. Everything it creates is dropped.

    uv run python measurements/knowledge_latency.py --admin-url URL --sizes 1e3,1e4,1e5 \\
        --dims 768,1536
"""

import argparse
import asyncio
import importlib
import os
import statistics
import sys
import time
import uuid

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, create_async_engine

from oaf_api.m06_agents import search
from oaf_api.m06_agents.search import MAX_DEPTH, MIN_DEPTH, nearest, search_set

HNSW = importlib.import_module("oaf_api.m06_agents.migrations.versions.0014_knowledge_hnsw")

VOCABULARY = 4_000
WORDS_PER_CHUNK = 80
THRESHOLD_MS = 200.0
THRESHOLD_SIZE = 100_000
THRESHOLD_RECALL = 0.95
RECALL_AT = 10

DDL = (
    "CREATE EXTENSION IF NOT EXISTS vector",
    "CREATE SCHEMA m06_agents",
    """CREATE TABLE m06_agents.knowledge_set_sources (
        tenant_id uuid NOT NULL, knowledge_set_id uuid NOT NULL, source_id uuid NOT NULL,
        source_name text NOT NULL, language text NOT NULL DEFAULT 'simple',
        PRIMARY KEY (tenant_id, knowledge_set_id, source_id))""",
    """CREATE TABLE m06_agents.knowledge_chunks (
        tenant_id uuid NOT NULL, knowledge_set_id uuid NOT NULL, source_id uuid NOT NULL,
        chunk_no integer NOT NULL, text text NOT NULL, tokens integer NOT NULL,
        tsv tsvector NOT NULL, embedding halfvec, embedding_model text,
        PRIMARY KEY (tenant_id, knowledge_set_id, source_id, chunk_no),
        FOREIGN KEY (tenant_id, knowledge_set_id, source_id)
            REFERENCES m06_agents.knowledge_set_sources
                (tenant_id, knowledge_set_id, source_id))""",
    "CREATE INDEX knowledge_chunks_tsv ON m06_agents.knowledge_chunks USING gin (tsv)",
)

# One set: one source, ``n`` chunks of ``WORDS_PER_CHUNK`` words from ``w0000``..``w3999``, each
# embedded with a vector of ``dim`` dimensions, generated in the server, in one of two shapes:
#
# * ``lowrank`` (the default): a random point of ``RANK`` dimensions, mapped linearly into ``dim``
#   (coordinate ``i`` is point coordinate ``i % RANK`` times a fixed weight in [0.5, 1.5)), plus
#   noise of ``NOISE`` relative size. Embeddings of text are like this: many dimensions, few
#   degrees of freedom, so the nearest neighbours are genuinely nearer than the rest.
# * ``uniform``: every coordinate independent in [-0.5, 0.5). The worst case for any approximate
#   index: in hundreds of dimensions every point is nearly as far as every other, so the "true"
#   top 10 is barely nearer than the 1,000th. It is reported, and is not what the threshold reads.
RANK = 32
NOISE = 0.05
VECTORS = {
    "lowrank": (
        "(SELECT array_agg(z.p[1 + (i % :rank)] * (0.5 + ((i * 7919) % 100) / 100.0) "
        "+ :noise * (random() - 0.5) ORDER BY i) FROM generate_series(0, :dim - 1) i)::halfvec"
    ),
    "uniform": "(SELECT array_agg(random() - 0.5) FROM generate_series(1, :dim) WHERE g >= 0)"
    "::halfvec",
}
LOAD = """
INSERT INTO m06_agents.knowledge_chunks
  (tenant_id, knowledge_set_id, source_id, chunk_no, text, tokens, tsv, embedding, embedding_model)
SELECT :t, :k, :s, g, x.body, 100, to_tsvector('simple', x.body), {vector}, 'measure'
  FROM generate_series(0, :n - 1) g
  CROSS JOIN LATERAL (
    SELECT string_agg('w' || lpad(floor(random() * :vocab)::int::text, 4, '0'), ' ')
           AS body
      FROM generate_series(1, :words) WHERE g >= 0
  ) x
  CROSS JOIN LATERAL (
    SELECT array_agg(random() - 0.5) AS p FROM generate_series(1, :rank) WHERE g >= 0
  ) z
"""


def _ms(samples: list[float]) -> tuple[float, float]:
    ordered = sorted(samples)
    p95 = ordered[max(0, int(round(0.95 * len(ordered))) - 1)]
    return statistics.median(ordered), p95


def _query_vector(q: int, dim: int, data: str) -> str:
    """Query ``q``: a fixed pseudo-random point of the data's own shape (no noise)."""
    if data == "lowrank":
        point = [((q * 7919 + j * 104729) % 1000) / 1000 - 0.5 for j in range(RANK)]
        values = [point[i % RANK] * (0.5 + ((i * 7919) % 100) / 100.0) for i in range(dim)]
    else:
        values = [((q * 7919 + i * 104729) % 1000) / 1000 - 0.5 for i in range(dim)]
    return "[" + ",".join(f"{v:.4f}" for v in values) + "]"


def _recall(found: list[search.Ranked], exact: list[search.Ranked]) -> float:
    truth = {c.key for c in exact[:RECALL_AT]}
    return len(truth & {c.key for c in found[:RECALL_AT]}) / max(1, len(truth))


async def _plan_uses_index(conn: AsyncConnection, params: dict[str, object], dim: int) -> bool:
    await conn.execute(text("SELECT set_config('hnsw.iterative_scan', 'relaxed_order', true)"))
    statement = search._APPROXIMATE[dim]  # noqa: SLF001 -- the statement search_set runs
    plan = (await conn.execute(text("EXPLAIN " + statement.text), params)).scalars().all()
    return any(f"knowledge_chunks_hnsw_{dim}" in line for line in plan)


async def _measure(args: argparse.Namespace) -> int:
    sizes = [int(float(s)) for s in args.sizes.split(",")]
    dims = [int(d) for d in args.dims.split(",")]
    depth = min(MAX_DEPTH, max(MIN_DEPTH, args.top_k * 4))
    scratch = f"oaf_knowledge_latency_{os.getpid()}"
    base = args.admin_url.replace("postgresql://", "postgresql+psycopg://", 1)
    admin = create_async_engine(base, isolation_level="AUTOCOMMIT")
    async with admin.connect() as conn:
        await conn.execute(text(f'CREATE DATABASE "{scratch}"'))
    engine = create_async_engine(base.rsplit("/", 1)[0] + f"/{scratch}")
    failed = False
    worst_p95: float | None = None
    worst_recall: float | None = None
    try:
        async with engine.begin() as conn:
            for statement in DDL:
                await conn.execute(text(statement))
            version = (
                await conn.execute(
                    text("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
                )
            ).scalar_one()
            server = (await conn.execute(text("SHOW server_version"))).scalar_one()
        index = (
            "exact search only (no vector index)"
            if args.exact_only
            else (
                f"HNSW per dimension {HNSW.DIMENSIONS}, exact below {search.EXACT_BELOW} chunks, "
                f"ef_search {search.EF_SEARCH}"
            )
        )
        shape = f"lowrank (rank {RANK}, noise {NOISE})" if args.data == "lowrank" else "uniform"
        print(f"postgres {server}, pgvector {version}, {index}, vectors {shape}")
        tenant = uuid.uuid4()
        for dim in dims:
            for n in sizes:
                sets = []
                async with engine.begin() as conn:
                    for _ in range(2):  # the measured set and a neighbour of the same size
                        kset, source = uuid.uuid4(), uuid.uuid4()
                        await conn.execute(
                            text(
                                "INSERT INTO m06_agents.knowledge_set_sources (tenant_id, "
                                "knowledge_set_id, source_id, source_name) "
                                "VALUES (:t, :k, :s, 'measured')"
                            ),
                            {"t": tenant, "k": kset, "s": source},
                        )
                        await conn.execute(
                            text(LOAD.format(vector=VECTORS[args.data])),
                            {
                                "t": tenant,
                                "k": kset,
                                "s": source,
                                "n": n,
                                "dim": dim,
                                "vocab": VOCABULARY,
                                "words": WORDS_PER_CHUNK,
                                "rank": RANK,
                                "noise": NOISE,
                            },
                        )
                        sets.append(kset)
                build_s = 0.0
                if not args.exact_only:
                    # Built after the load, as on an upgrade of an installation with data.
                    started = time.perf_counter()
                    async with engine.begin() as conn:
                        await conn.execute(text("SET LOCAL maintenance_work_mem = '2GB'"))
                        for statement in HNSW.INDEXES:
                            if f"hnsw_{dim} " in statement:
                                await conn.execute(text(statement))
                    build_s = time.perf_counter() - started
                async with engine.begin() as conn:
                    await conn.execute(text("ANALYZE m06_agents.knowledge_chunks"))
                kset = sets[0]
                base_params = {"tenant": tenant, "knowledge_set": kset}
                text_ms: list[float] = []
                hybrid_ms: list[float] = []
                exact_ms: list[float] = []
                recalls: list[float] = []
                control: list[float] = []
                indexed = not args.exact_only and dim in HNSW.DIMENSIONS
                async with engine.begin() as conn:
                    missed = await search_set(
                        conn,
                        **base_params,
                        embedding_dimension=dim,
                        query="zzabsent qqnowhere",
                        query_vector=None,
                        top_k=args.top_k,
                        token_budget=4_000,
                    )
                    if missed.chunks:
                        print(f"CONTROL FAILED size={n} dim={dim}: {len(missed.chunks)} rows")
                        failed = True
                    if indexed and n >= search.EXACT_BELOW:
                        params = {
                            "t": tenant,
                            "k": kset,
                            "depth": depth,
                            "v": _query_vector(0, dim, args.data),
                        }
                        if not await _plan_uses_index(conn, params, dim):
                            print(f"PLAN FAILED size={n} dim={dim}: no knowledge_chunks_hnsw_{dim}")
                            failed = True
                for q in range(args.queries):
                    query = f"w{q * 37 % VOCABULARY:04d} w{q * 91 % VOCABULARY:04d}"
                    vector = [float(x) for x in _query_vector(q, dim, args.data)[1:-1].split(",")]
                    literal = _query_vector(q, dim, args.data)
                    async with engine.begin() as conn:
                        start = time.perf_counter()
                        await search_set(
                            conn,
                            **base_params,
                            embedding_dimension=dim,
                            query=query,
                            query_vector=None,
                            top_k=args.top_k,
                            token_budget=4_000,
                        )
                        text_ms.append((time.perf_counter() - start) * 1000)
                    async with engine.begin() as conn:
                        start = time.perf_counter()
                        await search_set(
                            conn,
                            **base_params,
                            embedding_dimension=dim,
                            query=query,
                            query_vector=vector,
                            top_k=args.top_k,
                            token_budget=4_000,
                        )
                        hybrid_ms.append((time.perf_counter() - start) * 1000)
                    async with engine.begin() as conn:
                        start = time.perf_counter()
                        await search_set(
                            conn,
                            **base_params,
                            embedding_dimension=None,  # text list only; the exact list below
                            query=query,
                            query_vector=None,
                            top_k=args.top_k,
                            token_budget=4_000,
                        )
                        exact = await nearest(
                            conn,
                            tenant=tenant,
                            knowledge_set=kset,
                            dimension=dim,
                            literal=literal,
                            depth=depth,
                            exact=True,
                        )
                        exact_ms.append((time.perf_counter() - start) * 1000)
                    async with engine.begin() as conn:
                        used = await nearest(
                            conn,
                            tenant=tenant,
                            knowledge_set=kset,
                            dimension=dim,
                            literal=literal,
                            depth=depth,
                        )
                        # The control's truth: the nearest chunks to the opposite vector, which
                        # under cosine distance are the farthest from this one.
                        opposite = await nearest(
                            conn,
                            tenant=tenant,
                            knowledge_set=kset,
                            dimension=dim,
                            literal="[" + ",".join(repr(-v) for v in vector) + "]",
                            depth=depth,
                            exact=True,
                        )
                    recalls.append(_recall(used, exact))
                    control.append(_recall(used, opposite))
                t50, t95 = _ms(text_ms)
                h50, h95 = _ms(hybrid_ms)
                e50, e95 = _ms(exact_ms)
                recall = statistics.fmean(recalls)
                worst_control = max(control)
                if worst_control >= 0.5:
                    print(f"CONTROL FAILED size={n} dim={dim}: recall control {worst_control:.2f}")
                    failed = True
                print(
                    f"size={n:>7} dim={dim:>5}  text p50={t50:6.1f} p95={t95:6.1f}  "
                    f"hybrid p50={h50:6.1f} p95={h95:6.1f}  exact-hybrid p50={e50:6.1f} "
                    f"p95={e95:6.1f} ms  recall@{RECALL_AT}={recall:.3f} "
                    f"(min {min(recalls):.2f}, control max {worst_control:.2f})"
                    + (f"  index build {build_s:.0f} s" if build_s else "")
                )
                if n == THRESHOLD_SIZE:
                    worst_p95 = max(worst_p95 or 0.0, h95)
                    worst_recall = min(worst_recall if worst_recall is not None else 1.0, recall)
                async with engine.begin() as conn:
                    for d in HNSW.DIMENSIONS:
                        await conn.execute(
                            text(f"DROP INDEX IF EXISTS m06_agents.knowledge_chunks_hnsw_{d}")
                        )
                    await conn.execute(text("TRUNCATE m06_agents.knowledge_chunks"))
                    await conn.execute(text("DELETE FROM m06_agents.knowledge_set_sources"))
    finally:
        await engine.dispose()
        async with admin.connect() as conn:
            await conn.execute(text(f'DROP DATABASE IF EXISTS "{scratch}" WITH (FORCE)'))
        await admin.dispose()
    if worst_p95 is None or worst_recall is None:
        print(f"verdict: not measured at {THRESHOLD_SIZE} chunks")
    else:
        ok = worst_p95 <= THRESHOLD_MS and worst_recall >= THRESHOLD_RECALL
        print(
            f"verdict: {'PASS' if ok else 'FAIL'}: hybrid p95 {worst_p95:.1f} ms (<= "
            f"{THRESHOLD_MS:.0f}), recall@{RECALL_AT} {worst_recall:.3f} (>= {THRESHOLD_RECALL}) "
            f"at {THRESHOLD_SIZE} chunks"
        )
        failed = failed or not ok
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--admin-url", default=os.environ.get("OAF_BOOTSTRAP_ADMIN_URL"))
    parser.add_argument("--sizes", default="1e3,1e4,1e5")
    parser.add_argument("--dims", default="768,1536")
    parser.add_argument("--queries", type=int, default=30)
    parser.add_argument("--top-k", type=int, default=8)
    parser.add_argument("--exact-only", action="store_true")
    parser.add_argument("--data", choices=sorted(VECTORS), default="lowrank")
    args = parser.parse_args()
    if not args.admin_url:
        print("error: --admin-url (a superuser on a Postgres with pgvector) is required")
        return 2
    return asyncio.run(_measure(args))


if __name__ == "__main__":
    sys.exit(main())
