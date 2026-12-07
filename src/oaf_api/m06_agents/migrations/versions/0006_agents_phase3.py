# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The rest of M6's section 1 for phase 3 (oaf-api#45, phase 3 Task 3a).

The thin slice shipped ``agents``, ``agent_versions`` and ``edit_locks`` (``0001_agents``) and
slices 3 and 4 ``threads`` and ``thread_messages`` (``0002_threads``); this revision adds every
other table of contract M06 section 1, behind the tenant wall like those:

* ``agent_test_snapshots`` -- the immutable ``FrozenAgent`` of a **draft** taken when a test starts,
  which the test run executes and resumes on (kept, P3S-13);
* ``version_references`` -- who pins which agent version. Its foreign key to ``agent_versions``
  has no ``ON DELETE`` action, so a version something can still run cannot be deleted, by a route
  or by the cascade from its agent (rules 10, 13);
* ``knowledge_sources``, ``knowledge_sets``, ``knowledge_set_sources`` (the sources a set was
  built from, recorded when it is built) and ``knowledge_chunks`` (ADR 0005 rule 2), whose key
  names one of its set's recorded sources. A chunk's
  ``embedding`` is pgvector's ``halfvec`` **with no fixed dimension**, because the dimension is the
  tenant's embedding model's and the set records it; ``tsv`` carries a GIN index for the full-text
  half of search. A set is not owned by one agent's lifetime: a copy keeps the set its original
  pinned, so ``knowledge_sets.agent_id`` is the agent it was built for and no foreign key;
* ``notes``, ``agent_tests`` (the kernel's shared test format, P3S-20) and ``agent_test_results``;
* ``outbox`` -- this module's events (section 4), commit-safe as M5's and M18's are: ``xact`` is
  stamped by a trigger, and A76 returns whole finished transactions only.

Every table has composite keys ``(tenant_id, id)`` where anything points at it, and every foreign
key inside the schema names the tenant as well as the id, so a child row never points at another
tenant's parent. **No foreign key leaves this schema** (rules 4): a run of M9, a file of M18 and a
user of M1 are plain columns in their boundary form.

**The job credential** (section 1, the ruling of 2026-10-29 extending ADR 0006 A2; C5). It is
admitted on ``agents`` and ``agent_versions`` **for reading** (``current_published`` under a trigger
firing's job), and on ``agent_test_results``, ``knowledge_sets`` and ``outbox`` (the ``run.run.*``
event job writes test outcomes, marks an ingestion that ended without completing its set, and
writes that job's events). **No other M6 table admits it.** So the walls change on the three slice
tables: the wall of ``agents``, ``agent_versions`` and ``edit_locks`` now refuses the job every
write, ``agents`` and ``agent_versions`` keep their ``FOR SELECT`` policy that reads it back, and
``edit_locks``' read policy refuses it as well. ``threads`` and ``thread_messages`` name the kinds
they admit and never named the job. The new tables admit no delegation (no section 3 operation
admits one to them in this phase) and no ``file_link`` (oaf-api#391).

**A published version is never edited** (rules 10; global constraint *one agent lifecycle*). The
application login has never held ``UPDATE`` on ``agent_versions``; this adds a trigger, owned by the
migration owner, that refuses an ``UPDATE`` from anyone, the owner included, so a future grant or a
definer cannot make a version say something other than what was published. The same trigger
refuses a ``DELETE`` of a version from anyone, the owner and the cascade from its agent included, so
a ``(tenant, agent, version)`` key can never be deleted and written again with other content: the
only way a version goes is the grace-end purge of its whole tenant, while M2 has claimed it
(``oaf.tenant_purge_claimed``, as M5's tool versions), and that tenant's id is never used again.
An agent with a published version therefore cannot be deleted row-wise; deleting one is
oaf-api#47's, which keeps the row (and so every version number) rather than removing it.
``agent_test_snapshots`` are immutable for the same reason and get the trigger on ``UPDATE``; a
snapshot goes with its agent.

**The ``vector`` extension** is created by bootstrap as the administrator (``db/bootstrap.py``; plan
Gaps 14), never here: the migrate login may not create it. This revision fails on a database
without it, which is the point -- the guard and bootstrap both say so first.

**No grant to an application role here.** The tasks that build each feature grant what their code
reads and writes (oaf-api#47 drafts and publish, oaf-api#49 knowledge, oaf-api#50 memory,
oaf-api#51 tests), as M5's schema task left its tables. The purge owner's grants are in
``0007_agents_definers``, with the purge that uses them.
"""

from alembic import op

revision = "0006_agents_phase3"
down_revision = "0005_purge_tenant_rows"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"
NO_FILE_LINK = "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
NO_JOB = "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'job'"
TENANT = "tenant_id = (SELECT oaf.current_tenant())"
NO_DELEGATION_NO_LINK = (
    f"{TENANT} AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation' "
    f"AND {NO_FILE_LINK}"
)
NO_DELEGATION_NO_JOB_NO_LINK = (
    f"{TENANT} AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation' "
    f"AND {NO_JOB} AND {NO_FILE_LINK}"
)
TENANT_NO_JOB_NO_LINK = f"{TENANT} AND {NO_JOB} AND {NO_FILE_LINK}"

# Section 1: the tables whose wall admits the job credential, and those that refuse it.
JOB_TABLES = ("agent_test_results", "knowledge_sets", "outbox")
NO_JOB_TABLES = (
    "agent_test_snapshots",
    "version_references",
    "knowledge_sources",
    "knowledge_set_sources",
    "knowledge_chunks",
    "notes",
    "agent_tests",
)
NEW_TABLES = (*JOB_TABLES, *NO_JOB_TABLES)

# Section 4's event types, exactly.
EVENT_TYPES = (
    "agents.agent.created",
    "agents.agent.deleted",
    "agents.version.published",
    "agents.agent.stopped",
    "agents.knowledge_set.ready",
    "agents.knowledge_set.failed",
    "agents.test_run.completed",
)
REFERRER_KINDS = ("agent", "workflow", "template")
SOURCE_KINDS = ("text", "file", "url")
SOURCE_STATUSES = ("pending", "ready", "failed")
SET_STATUSES = ("building", "ready", "failed")
KNOWLEDGE_MODES = ("prompt", "indexed")


def _in(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{v}'" for v in values)


TABLES: tuple[str, ...] = (
    f"""
    CREATE TABLE {SCHEMA}.agent_test_snapshots (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        agent_id uuid NOT NULL,
        -- The draft revision frozen, with every pin resolved once at test start.
        draft_revision bigint NOT NULL CHECK (draft_revision >= 1),
        definition jsonb NOT NULL CHECK (jsonb_typeof(definition) = 'object'),
        created_by text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (tenant_id, id),
        FOREIGN KEY (tenant_id, agent_id)
            REFERENCES {SCHEMA}.agents (tenant_id, id) ON DELETE CASCADE
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.version_references (
        tenant_id uuid NOT NULL,
        referrer_kind text NOT NULL CHECK (referrer_kind IN ({_in(REFERRER_KINDS)})),
        -- The referrer in its boundary form (``agt_``, ``wf_`` or a template's id).
        referrer_id text NOT NULL CHECK (length(referrer_id) BETWEEN 1 AND 80),
        referrer_version integer NOT NULL CHECK (referrer_version >= 1),
        agent_id uuid NOT NULL,
        version integer NOT NULL CHECK (version >= 1),
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, referrer_kind, referrer_id, referrer_version, agent_id, version),
        -- No ON DELETE action: a referenced version cannot be deleted, not even by its agent's
        -- cascade, until its referrer releases it (rules 10, 13).
        FOREIGN KEY (tenant_id, agent_id, version)
            REFERENCES {SCHEMA}.agent_versions (tenant_id, agent_id, version)
    )
    """,
    f"CREATE INDEX version_references_by_version ON {SCHEMA}.version_references "
    "(tenant_id, agent_id, version)",
    f"""
    CREATE TABLE {SCHEMA}.knowledge_sources (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        agent_id uuid NOT NULL,
        kind text NOT NULL CHECK (kind IN ({_in(SOURCE_KINDS)})),
        name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
        -- Exactly one of these, by kind: typed text, a file of M18, a URL.
        body text,
        file_id uuid,
        url text CHECK (url IS NULL OR length(url) BETWEEN 1 AND 2048),
        token_count integer CHECK (token_count IS NULL OR token_count >= 0),
        status text NOT NULL DEFAULT 'pending' CHECK (status IN ({_in(SOURCE_STATUSES)})),
        created_by text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        CHECK ((kind = 'text') = (body IS NOT NULL)),
        CHECK ((kind = 'file') = (file_id IS NOT NULL)),
        CHECK ((kind = 'url') = (url IS NOT NULL)),
        UNIQUE (tenant_id, id),
        FOREIGN KEY (tenant_id, agent_id)
            REFERENCES {SCHEMA}.agents (tenant_id, id) ON DELETE CASCADE
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.knowledge_sets (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        -- The agent it was built for. No foreign key: a copy keeps the set its original pinned,
        -- and the set outlives that agent while any version pins it.
        agent_id uuid NOT NULL,
        -- The digest of the sources it was built from: unchanged knowledge reuses a ready set.
        source_digest text NOT NULL CHECK (length(source_digest) BETWEEN 1 AND 200),
        mode text NOT NULL CHECK (mode IN ({_in(KNOWLEDGE_MODES)})),
        token_count integer NOT NULL DEFAULT 0 CHECK (token_count >= 0),
        embedding_model text CHECK (embedding_model IS NULL
            OR length(embedding_model) BETWEEN 1 AND 200),
        embedding_dimension integer CHECK (embedding_dimension IS NULL
            OR embedding_dimension >= 1),
        status text NOT NULL DEFAULT 'building' CHECK (status IN ({_in(SET_STATUSES)})),
        reason_code text CHECK (reason_code IS NULL OR length(reason_code) BETWEEN 1 AND 120),
        -- The system run that ingests it (M9, ``run_`` and 32 hex), once started.
        ingestion_run_id text CHECK (ingestion_run_id IS NULL
            OR length(ingestion_run_id) BETWEEN 1 AND 80),
        created_at timestamptz NOT NULL DEFAULT now(),
        finished_at timestamptz,
        CHECK ((embedding_model IS NULL) = (embedding_dimension IS NULL)),
        CHECK ((status = 'failed') = (reason_code IS NOT NULL)),
        CHECK ((status = 'building') = (finished_at IS NULL)),
        UNIQUE (tenant_id, id)
    )
    """,
    f"CREATE INDEX knowledge_sets_by_digest ON {SCHEMA}.knowledge_sets "
    "(tenant_id, agent_id, source_digest)",
    # The sources a set was built from, recorded when it is built. No foreign key to the source
    # (a draft's source may go while a pinned set keeps its chunks, and a set outlives its agent);
    # ``knowledge_set_source`` checks the source when the row is written. A chunk's key names one
    # of these rows, so a chunk can only come from a source of its own set.
    f"""
    CREATE TABLE {SCHEMA}.knowledge_set_sources (
        tenant_id uuid NOT NULL,
        knowledge_set_id uuid NOT NULL,
        source_id uuid NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, knowledge_set_id, source_id),
        FOREIGN KEY (tenant_id, knowledge_set_id)
            REFERENCES {SCHEMA}.knowledge_sets (tenant_id, id) ON DELETE CASCADE
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.knowledge_chunks (
        tenant_id uuid NOT NULL,
        knowledge_set_id uuid NOT NULL,
        -- The source it came from: one of its set's recorded sources (``knowledge_set_sources``).
        source_id uuid NOT NULL,
        chunk_no integer NOT NULL CHECK (chunk_no >= 0),
        text text NOT NULL,
        tokens integer NOT NULL CHECK (tokens >= 0),
        tsv tsvector NOT NULL,
        -- No fixed dimension: it is the tenant's embedding model's, recorded on the set. Found
        -- through the default search path in schema ``public`` (bootstrap's ``ensure_extensions``).
        embedding halfvec,
        embedding_model text CHECK (embedding_model IS NULL
            OR length(embedding_model) BETWEEN 1 AND 200),
        CHECK ((embedding IS NULL) = (embedding_model IS NULL)),
        PRIMARY KEY (tenant_id, knowledge_set_id, source_id, chunk_no),
        FOREIGN KEY (tenant_id, knowledge_set_id, source_id)
            REFERENCES {SCHEMA}.knowledge_set_sources (tenant_id, knowledge_set_id, source_id)
            ON DELETE CASCADE
    )
    """,
    f"CREATE INDEX knowledge_chunks_tsv ON {SCHEMA}.knowledge_chunks USING gin (tsv)",
    f"""
    CREATE TABLE {SCHEMA}.notes (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        agent_id uuid NOT NULL,
        -- None for an agent-wide note; the thread for a per-thread one.
        thread_id uuid,
        text text NOT NULL CHECK (length(text) >= 1),
        -- The run that saved it (M9, ``run_`` and 32 hex).
        run_id text NOT NULL CHECK (length(run_id) BETWEEN 1 AND 80),
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (tenant_id, id),
        FOREIGN KEY (tenant_id, agent_id)
            REFERENCES {SCHEMA}.agents (tenant_id, id) ON DELETE CASCADE,
        FOREIGN KEY (tenant_id, thread_id)
            REFERENCES {SCHEMA}.threads (tenant_id, id) ON DELETE CASCADE
    )
    """,
    f"CREATE INDEX notes_by_agent ON {SCHEMA}.notes (tenant_id, agent_id, thread_id, created_at)",
    f"""
    CREATE TABLE {SCHEMA}.agent_tests (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        agent_id uuid NOT NULL,
        name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
        -- The kernel's shared ``TestCase``: input plus assertions (P3S-20). A reviewer-agent
        -- assertion carries the reviewer version pinned at creation (P3S-11).
        test_case jsonb NOT NULL CHECK (jsonb_typeof(test_case) = 'object'),
        created_by text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (tenant_id, id),
        FOREIGN KEY (tenant_id, agent_id)
            REFERENCES {SCHEMA}.agents (tenant_id, id) ON DELETE CASCADE
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.agent_test_results (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        agent_id uuid NOT NULL,
        test_id uuid NOT NULL,
        -- What ran: a draft revision (a test snapshot) or a published version, never both.
        draft_revision bigint CHECK (draft_revision IS NULL OR draft_revision >= 1),
        version integer CHECK (version IS NULL OR version >= 1),
        run_id text NOT NULL CHECK (length(run_id) BETWEEN 1 AND 80),
        passed boolean NOT NULL,
        details jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(details) = 'array'),
        created_at timestamptz NOT NULL DEFAULT now(),
        CHECK ((draft_revision IS NULL) <> (version IS NULL)),
        UNIQUE (tenant_id, id),
        -- One outcome per test per run: the event job is retried, never doubled.
        UNIQUE (tenant_id, test_id, run_id),
        FOREIGN KEY (tenant_id, agent_id)
            REFERENCES {SCHEMA}.agents (tenant_id, id) ON DELETE CASCADE,
        FOREIGN KEY (tenant_id, test_id)
            REFERENCES {SCHEMA}.agent_tests (tenant_id, id) ON DELETE CASCADE
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.outbox (
        seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        type text NOT NULL CHECK (type IN ({_in(EVENT_TYPES)})),
        actor_kind text NOT NULL,
        actor_id text NOT NULL,
        payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
        created_at timestamptz NOT NULL DEFAULT now(),
        xact xid8 NOT NULL DEFAULT pg_current_xact_id()
    )
    """,
    f"CREATE INDEX outbox_xact_seq_idx ON {SCHEMA}.outbox (xact, seq)",
)

# Trigger functions, not definers: each runs as whoever writes the row, and is owned by the
# migration owner, which is what makes the refusal hold against the owner too.
TRIGGERS: tuple[str, ...] = (
    # As M5's and M18's: the inserting transaction's id whatever the writer supplied, never changed.
    """CREATE FUNCTION m06_agents.outbox_stamp_xact() RETURNS trigger
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF NEW.xact IS DISTINCT FROM OLD.xact THEN
      RAISE EXCEPTION 'outbox: xact cannot change' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  NEW.xact := pg_current_xact_id();
  RETURN NEW;
END
$$""",
    f"REVOKE EXECUTE ON FUNCTION {SCHEMA}.outbox_stamp_xact() FROM PUBLIC",
    f"CREATE TRIGGER outbox_stamp_xact BEFORE INSERT OR UPDATE OF xact ON {SCHEMA}.outbox "
    "FOR EACH ROW EXECUTE FUNCTION m06_agents.outbox_stamp_xact()",
    # A published version, and a test's frozen draft, is never rewritten, by anyone (rules 10). A
    # published version is never deleted either, so its key cannot be deleted and inserted again
    # with other content; a tenant's versions go only with the purge M2 has claimed for that
    # tenant, as M5's tool versions do (``m05_tools.tool_version_immutable``).
    """CREATE FUNCTION m06_agents.frozen_definition_immutable() RETURNS trigger
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP = 'DELETE' AND TG_TABLE_NAME = 'agent_versions' THEN
    IF COALESCE(oaf.tenant_purge_claimed(OLD.tenant_id), false) THEN
      RETURN OLD;
    END IF;
    RAISE EXCEPTION 'a published agent version is never deleted' USING ERRCODE = '42501';
  END IF;
  RAISE EXCEPTION 'a frozen agent definition is immutable' USING ERRCODE = '42501';
END
$$""",
    f"REVOKE EXECUTE ON FUNCTION {SCHEMA}.frozen_definition_immutable() FROM PUBLIC",
    # A set's recorded source is a source of the same tenant and of the agent the set was built
    # for. A foreign key cannot say it (a draft's source may go while a pinned set keeps it), so the
    # check is made when the row is written, as its writer: the wall shows that writer its own
    # tenant's sources and sets alone, and the tenant is compared explicitly as well.
    """CREATE FUNCTION m06_agents.knowledge_set_source() RETURNS trigger
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP = 'UPDATE'
     AND NEW.tenant_id IS NOT DISTINCT FROM OLD.tenant_id
     AND NEW.knowledge_set_id IS NOT DISTINCT FROM OLD.knowledge_set_id
     AND NEW.source_id IS NOT DISTINCT FROM OLD.source_id THEN
    RETURN NEW;
  END IF;
  IF NOT EXISTS (
    SELECT 1
      FROM m06_agents.knowledge_sets k
      JOIN m06_agents.knowledge_sources s
        ON s.tenant_id = k.tenant_id AND s.agent_id = k.agent_id
     WHERE k.tenant_id = NEW.tenant_id
       AND k.id = NEW.knowledge_set_id
       AND s.id = NEW.source_id
  ) THEN
    RAISE EXCEPTION 'a knowledge set names a source outside its agent'
      USING ERRCODE = '23503';
  END IF;
  RETURN NEW;
END
$$""",
    f"REVOKE EXECUTE ON FUNCTION {SCHEMA}.knowledge_set_source() FROM PUBLIC",
    "CREATE TRIGGER knowledge_set_source BEFORE INSERT OR UPDATE "
    f"ON {SCHEMA}.knowledge_set_sources "
    "FOR EACH ROW EXECUTE FUNCTION m06_agents.knowledge_set_source()",
    "CREATE TRIGGER frozen_definition_immutable BEFORE UPDATE OR DELETE "
    f"ON {SCHEMA}.agent_versions "
    "FOR EACH ROW EXECUTE FUNCTION m06_agents.frozen_definition_immutable()",
    f"CREATE TRIGGER frozen_definition_immutable BEFORE UPDATE ON {SCHEMA}.agent_test_snapshots "
    "FOR EACH ROW EXECUTE FUNCTION m06_agents.frozen_definition_immutable()",
)


def _walls() -> list[str]:
    statements: list[str] = []
    for table in NEW_TABLES:
        wall = NO_DELEGATION_NO_LINK if table in JOB_TABLES else NO_DELEGATION_NO_JOB_NO_LINK
        statements += [
            f"ALTER TABLE {SCHEMA}.{table} ENABLE ROW LEVEL SECURITY",
            f"ALTER TABLE {SCHEMA}.{table} FORCE ROW LEVEL SECURITY",
            f"CREATE POLICY tenant_wall ON {SCHEMA}.{table} USING ({wall}) WITH CHECK ({wall})",
        ]
    # The slice's three tables: the job reads agents and versions only, and writes none of them.
    for table in ("agents", "agent_versions", "edit_locks"):
        statements.append(
            f"ALTER POLICY tenant_wall ON {SCHEMA}.{table} "
            f"USING ({NO_DELEGATION_NO_JOB_NO_LINK}) WITH CHECK ({NO_DELEGATION_NO_JOB_NO_LINK})"
        )
    statements.append(
        f"ALTER POLICY tenant_read ON {SCHEMA}.edit_locks USING ({TENANT_NO_JOB_NO_LINK})"
    )
    return statements


def upgrade() -> None:
    for statement in (*TABLES, *TRIGGERS, *_walls()):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
