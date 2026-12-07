# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Knowledge: an HNSW index per embedding dimension, and the run-end job's grants (oaf-api#49;
ADR 0005 rule 5).

* **One HNSW index per dimension.** Exact search measured 353-383 ms p95 at 100,000 chunks
  (``measurements/results/knowledge-2026-11-19.txt``), over ADR 0005's 200 ms. Rule 5 asks for a
  partial expression index "per embedding model and dimension", but models are tenant data and a
  migration cannot name them; the ruling on oaf-api#49 is one partial expression index per
  dimension, ``(embedding::halfvec(D)) halfvec_cosine_ops WHERE vector_dims(embedding) = D``, for
  each ``D`` in ``search.INDEXED_DIMENSIONS``. Vectors of different models never meet in one
  search: a search reads one set, and a set holds one model's vectors (``complete_set``). The list
  is written out here rather than imported, so this revision says the same thing for good.
* ``knowledge_sets_by_ingestion_run``: the run-end job finds a set by its ingestion run when the
  run's input is not kept.
* **The event worker's login** (where the ``run.run.*`` job runs) may read the columns of
  ``knowledge_sets`` that job decides on and set the three that fail a set: an ingestion run that
  ended without completing its set fails it (contract M06 section 4 *Consumed*). The policy of
  ``knowledge_sets`` already admits the ``job`` credential (``0006_agents_phase3``, C5);
  ``0011_knowledge``'s trigger still refuses any change to a finished set, from this login too.
  It gains no grant on ``knowledge_sources`` (C5 admits the job on no other M6 table), so a draft's
  sources keep ``pending``, and ``getAgentKnowledge`` answers them by their set's outcome.
"""

from alembic import op

revision = "0014_knowledge_hnsw"
down_revision = "0013_agents_profile"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"
DIMENSIONS: tuple[int, ...] = (384, 512, 768, 1024, 1536, 3072)

INDEXES: tuple[str, ...] = (
    *(
        f"CREATE INDEX knowledge_chunks_hnsw_{d} ON {SCHEMA}.knowledge_chunks "
        f"USING hnsw ((CAST(embedding AS halfvec({d}))) halfvec_cosine_ops) "
        f"WHERE vector_dims(embedding) = {d}"
        for d in DIMENSIONS
    ),
    f"CREATE INDEX knowledge_sets_by_ingestion_run ON {SCHEMA}.knowledge_sets "
    "(tenant_id, ingestion_run_id) WHERE ingestion_run_id IS NOT NULL",
)

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    "GRANT SELECT (tenant_id, id, agent_id, status, ingestion_run_id) "
    f"ON {SCHEMA}.knowledge_sets TO oaf_worker",
    f"GRANT UPDATE (status, reason_code, finished_at) ON {SCHEMA}.knowledge_sets TO oaf_worker",
)


def upgrade() -> None:
    for statement in (*INDEXES, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
