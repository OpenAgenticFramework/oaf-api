# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Knowledge: sources, immutable sets, chunks and search (oaf-api#49, phase 3 Task 4; ADR 0005).

* ``knowledge_sources.language`` -- the full-text configuration of the source (ADR 0005 rule 3):
  ``english``, ``spanish``, or ``simple`` for anything else. A source's chunks are indexed and
  queried with it.
* ``knowledge_set_sources.source_name`` and ``.language`` -- what a set was built from, recorded
  when it is built. A draft's source may be removed while a pinned set keeps its chunks, so search
  names a chunk's source, and parses the query for it, from the set's own record and never from the
  draft's row. No row has ever been written to this table (no role held ``INSERT`` on it), so the
  name needs no default.
* **A finished set is immutable, in the database as well as in the service** (ADR 0005 rule 2;
  ``knowledge.set_immutable``). ``knowledge_set_building`` refuses a chunk or a recorded source
  written to a set that is not ``building``; ``knowledge_set_finished`` refuses any change to a set
  once it is ``ready`` or ``failed``. Both are trigger functions owned by the migration owner, so
  they hold against every writer, the owner included. A ``DELETE`` is not refused: a tenant's rows
  go with its purge, and a set no version can run any more is removed whole (rule 9).
* The application login's grants on the four knowledge tables: what ``addKnowledgeSource``,
  ``removeKnowledgeSource``, ``writeKnowledgeChunks``, ``completeKnowledgeSet``,
  ``getAgentKnowledge`` and ``searchKnowledge`` read and write, and nothing more. No ``DELETE`` on
  a set, a recorded source or a chunk.
"""

from alembic import op

revision = "0011_knowledge"
down_revision = "0010_memory"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"
LANGUAGES = "'english', 'spanish', 'simple'"

COLUMNS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.knowledge_sources ADD COLUMN language text NOT NULL "
    f"DEFAULT 'simple' CHECK (language IN ({LANGUAGES}))",
    f"ALTER TABLE {SCHEMA}.knowledge_set_sources ADD COLUMN source_name text NOT NULL "
    "CHECK (length(source_name) BETWEEN 1 AND 200)",
    f"ALTER TABLE {SCHEMA}.knowledge_set_sources ADD COLUMN language text NOT NULL "
    f"DEFAULT 'simple' CHECK (language IN ({LANGUAGES}))",
)

TRIGGERS: tuple[str, ...] = (
    # Read as the writer: the wall shows it its own tenant's sets only, so a set of another tenant
    # is not building either, and the write is refused.
    """CREATE FUNCTION m06_agents.knowledge_set_building() RETURNS trigger
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM m06_agents.knowledge_sets k
     WHERE k.tenant_id = NEW.tenant_id
       AND k.id = NEW.knowledge_set_id
       AND k.status = 'building'
  ) THEN
    RAISE EXCEPTION 'a finished knowledge set is immutable' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END
$$""",
    f"REVOKE EXECUTE ON FUNCTION {SCHEMA}.knowledge_set_building() FROM PUBLIC",
    "CREATE TRIGGER knowledge_set_building BEFORE INSERT OR UPDATE "
    f"ON {SCHEMA}.knowledge_chunks "
    "FOR EACH ROW EXECUTE FUNCTION m06_agents.knowledge_set_building()",
    "CREATE TRIGGER knowledge_set_building BEFORE INSERT OR UPDATE "
    f"ON {SCHEMA}.knowledge_set_sources "
    "FOR EACH ROW EXECUTE FUNCTION m06_agents.knowledge_set_building()",
    """CREATE FUNCTION m06_agents.knowledge_set_finished() RETURNS trigger
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog AS $$
BEGIN
  IF OLD.status <> 'building' THEN
    RAISE EXCEPTION 'a finished knowledge set is immutable' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END
$$""",
    f"REVOKE EXECUTE ON FUNCTION {SCHEMA}.knowledge_set_finished() FROM PUBLIC",
    f"CREATE TRIGGER knowledge_set_finished BEFORE UPDATE ON {SCHEMA}.knowledge_sets "
    "FOR EACH ROW EXECUTE FUNCTION m06_agents.knowledge_set_finished()",
)

GRANTS: tuple[str, ...] = (
    # The draft's sources: added, listed, removed; ingestion marks each one ready or failed.
    f"GRANT SELECT, INSERT, DELETE ON {SCHEMA}.knowledge_sources TO oaf_app",
    f"GRANT UPDATE (status, token_count) ON {SCHEMA}.knowledge_sources TO oaf_app",
    # A set is created building; its ingestion run is recorded; completion finishes it once.
    f"GRANT SELECT, INSERT ON {SCHEMA}.knowledge_sets TO oaf_app",
    "GRANT UPDATE (status, mode, token_count, embedding_model, embedding_dimension, "
    f"reason_code, ingestion_run_id, finished_at) ON {SCHEMA}.knowledge_sets TO oaf_app",
    f"GRANT SELECT, INSERT ON {SCHEMA}.knowledge_set_sources TO oaf_app",
    # A retried ingestion writes the same chunk again while the set is still building.
    f"GRANT SELECT, INSERT ON {SCHEMA}.knowledge_chunks TO oaf_app",
    "GRANT UPDATE (text, tokens, tsv, embedding, embedding_model) "
    f"ON {SCHEMA}.knowledge_chunks TO oaf_app",
)


def upgrade() -> None:
    for statement in (*COLUMNS, *TRIGGERS, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
