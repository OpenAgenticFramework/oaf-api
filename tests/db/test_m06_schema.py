# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's phase 3 schema and definers at the database (oaf-api#45, phase 3 Task 3a).

What is measured here, as the roles that really reach each object:

* the ``job`` credential reads ``agents``, ``agent_versions``, ``agent_test_results``,
  ``knowledge_sets`` and ``outbox`` and **no other** M6 table, and writes only the last three
  (section 1, the ruling of 2026-10-29; C5), with a ``session`` beside it as the control that the
  rows are there to reach;
* a published version is never rewritten: ``oaf_app`` holds no ``UPDATE`` on ``agent_versions``,
  and the trigger refuses one even from a role that is granted it, and from the table's owner;
* the ``vector`` extension is there, ``knowledge_chunks.embedding`` is ``halfvec`` with no fixed
  dimension and ``tsv`` has a GIN index, and the guard reports a database without the extension;
* M6's outbox reader holds nothing but ``SELECT`` on that one table, and A76/A77 answer ids and
  queue through A92;
* a published version is never deleted, so its key never holds other content; a knowledge chunk
  names a source its set recorded, of the set's tenant and agent; no foreign key leaves the schema;
* ``oaf_app`` can call neither A76 nor A77: both reach every tenant's events;
* ``host_grants`` (OpenAgenticFramework#55) holds one row per agent and host, a plain lowercase
  host only, behind the tenant's wall; a ``job`` reads it (a scheduled run gets its grants) and
  writes none, and the API login never rewrites a grant.
"""

import hashlib
import uuid

import psycopg
import pytest
from psycopg import errors
from sqlalchemy.engine import Connection

from oaf_api.db.guard.check import check_database
from oaf_api.db.guard.manifest import MAINT, MANIFEST, OWNER
from tests.purge_rows import seed_m06

from .conftest import Install

TENANT = uuid.UUID(int=0x45A)
OTHER = uuid.UUID(int=0x45B)
SCOPE = "SELECT set_config('app.credential_hash', %s, true), set_config('app.tenant_id', %s, true)"

SCHEMA = "m06_agents"
# Section 1: what a job may read, and of those what it may write.
JOB_READS = frozenset(
    {"agents", "agent_versions", "agent_test_results", "knowledge_sets", "outbox", "host_grants"}
)
JOB_WRITES = frozenset({"agent_test_results", "knowledge_sets", "outbox"})
TENANT_TABLES = frozenset(
    {
        "agents",
        "agent_versions",
        "edit_locks",
        "threads",
        "thread_messages",
        "agent_test_snapshots",
        "version_references",
        "knowledge_sources",
        "knowledge_sets",
        "knowledge_set_sources",
        "knowledge_chunks",
        "notes",
        "agent_tests",
        "agent_test_results",
        "outbox",
        "host_grants",
    }
)
# The two tables whose rows the immutability trigger refuses to rewrite, for anyone.
FROZEN = frozenset({"agent_versions", "agent_test_snapshots"})
READER = "m06_agents_outbox_reader"
EVENT_JOBS = "m06_agents_event_jobs"


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _tables(conn: psycopg.Connection) -> set[str]:
    rows = conn.execute(
        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = %s AND c.relkind IN ('r', 'p') AND EXISTS (SELECT 1 FROM pg_attribute a "
        "WHERE a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped)",
        (SCHEMA,),
    ).fetchall()
    return {r[0] for r in rows}


def _credential(conn: psycopg.Connection, kind: str, tenant: uuid.UUID = TENANT) -> str:
    """A live credential of ``kind`` for ``tenant``; its hash, which is what the scope names."""
    value = _hash(f"t5-m06-{kind}-{uuid.uuid4()}")
    conn.execute(
        "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at) "
        "VALUES (%s, %s, %s, %s, now() + interval '15 minutes')",
        (value, tenant, kind, None if kind == "job" else uuid.uuid4()),
    )
    return value


# --- the job credential ---------------------------------------------------------------------------


def test_job_credential_admitted_only_on_listed_tables(superuser: psycopg.Connection) -> None:
    """Every tenant table, reached through its walls alone: a throwaway role that holds ``SELECT``
    and ``UPDATE`` on all of them, so what decides is the policy and not a grant. A write is a
    no-op ``UPDATE`` (it sets ``tenant_id`` to itself), so it counts the rows the wall lets the
    credential change without changing any."""
    conn = superuser
    # Every tenant table of the schema is listed here, so a table added later is decided here
    # rather than admitting a job by default.
    assert _tables(conn) == TENANT_TABLES
    seed_m06(conn, TENANT)
    seed_m06(conn, OTHER)
    job, session = _credential(conn, "job"), _credential(conn, "session")
    role = f"t5_m06_reach_{uuid.uuid4().hex[:8]}"
    conn.execute(f"CREATE ROLE {role} NOLOGIN NOBYPASSRLS")
    conn.execute(f"GRANT USAGE ON SCHEMA {SCHEMA}, oaf TO {role}")
    conn.execute(f"GRANT SELECT, UPDATE ON ALL TABLES IN SCHEMA {SCHEMA} TO {role}")
    conn.execute(
        "GRANT EXECUTE ON FUNCTION oaf.current_tenant(), oaf.current_credential_kind(), "
        # The thread walls name an API key's own id and a run's own thread (oaf-api#50), as
        # ``oaf_app`` may.
        "oaf.current_subject(), oaf.current_credential_id(), oaf.current_run_thread(), "
        "oaf.member_profiles() "
        f"TO {role}"
    )

    def reach(credential: str) -> tuple[dict[str, int], dict[str, int]]:
        reads: dict[str, int] = {}
        writes: dict[str, int] = {}
        conn.autocommit = False
        try:
            for table in sorted(TENANT_TABLES):
                with conn.transaction(force_rollback=True):
                    conn.execute(f"SET LOCAL ROLE {role}")
                    conn.execute(SCOPE, (credential, str(TENANT)))
                    row = conn.execute(f"SELECT count(*) FROM {SCHEMA}.{table}").fetchone()  # noqa: S608
                    assert row is not None
                    reads[table] = int(row[0])
                with conn.transaction(force_rollback=True):
                    conn.execute(f"SET LOCAL ROLE {role}")
                    conn.execute(SCOPE, (credential, str(TENANT)))
                    try:
                        cur = conn.execute(f"UPDATE {SCHEMA}.{table} SET tenant_id = tenant_id")  # noqa: S608
                        writes[table] = cur.rowcount
                    except errors.InsufficientPrivilege as refused:
                        # The immutability trigger: the wall let the row through to it.
                        assert table in FROZEN and "immutable" in str(refused), refused
                        writes[table] = -1
        finally:
            conn.autocommit = True
        return reads, writes

    # The control: a session of the tenant reaches its own rows in every table but the two that
    # admit a person's own rows only (threads and their turns, planted for another user) -- and
    # the trigger stops it on the two frozen tables, after the wall has let it through.
    reads, writes = reach(session)
    person_only = {"threads", "thread_messages"}
    assert all(reads[t] >= 1 for t in TENANT_TABLES - person_only), reads
    assert all(writes[t] != 0 for t in TENANT_TABLES - person_only), writes
    assert {writes[t] for t in FROZEN} == {-1}, writes

    reads, writes = reach(job)
    assert {t for t, n in reads.items() if n > 0} == JOB_READS, reads
    assert {t for t, n in writes.items() if n != 0} == JOB_WRITES, writes
    # And only the tenant's own: one row of each in the six it reads (OTHER's are not seen).
    assert {t: reads[t] for t in JOB_READS} == dict.fromkeys(JOB_READS, 1), reads


# --- a published version is never rewritten -------------------------------------------------------


def test_agent_versions_rows_cannot_be_updated_by_application_roles(
    superuser: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    conn = superuser
    seed_m06(conn, TENANT)
    session = _credential(conn, "session")
    update = f"UPDATE {SCHEMA}.agent_versions SET definition = '{{\"changed\": true}}'::jsonb"
    # The API login holds no UPDATE on the table at all.
    with psycopg.connect(install.url("oaf_app", fresh_db)) as app:
        app.execute(SCOPE, (session, str(TENANT)))
        with pytest.raises(errors.InsufficientPrivilege, match="permission denied for table"):
            app.execute(update)
    # Granted one by mistake, it is still refused, by the trigger and not by the grant; and so is
    # the table's own owner, which needs no grant.
    conn.autocommit = False
    try:
        for role, grant in (("oaf_app", True), (OWNER, False)):
            with conn.transaction(force_rollback=True):
                if grant:
                    conn.execute(f"GRANT UPDATE ON {SCHEMA}.agent_versions TO {role}")
                conn.execute(f"SET LOCAL ROLE {role}")
                conn.execute(SCOPE, (session, str(TENANT)))
                assert conn.execute(f"SELECT count(*) FROM {SCHEMA}.agent_versions").fetchone() == (
                    1,
                )
                with pytest.raises(errors.InsufficientPrivilege, match="definition is immutable"):
                    conn.execute(update)
    finally:
        conn.autocommit = True
    # Nobody but the owner and the operator holds UPDATE on either frozen table.
    holders = conn.execute(
        "SELECT r.rolname, t FROM pg_roles r, unnest(%s::text[]) t WHERE NOT r.rolsuper "
        "AND r.rolname NOT IN (%s, %s) AND r.rolname NOT LIKE 'pg\\_%%' "
        "AND has_table_privilege(r.rolname, 'm06_agents.' || t, 'UPDATE')",
        (sorted(FROZEN), OWNER, MAINT),
    ).fetchall()
    assert holders == []
    assert conn.execute(
        "SELECT definition FROM m06_agents.agent_versions WHERE tenant_id = %s", (TENANT,)
    ).fetchone() == ({},)


# --- pgvector -------------------------------------------------------------------------------------


def test_vector_extension_present(superuser: psycopg.Connection) -> None:
    row = superuser.execute(
        "SELECT n.nspname, string_to_array(e.extversion, '.')::int[] >= ARRAY[0, 7] "
        "FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace "
        "WHERE e.extname = 'vector'"
    ).fetchone()
    # In ``public``, and new enough to have ``halfvec`` (pgvector 0.7).
    assert row == ("public", True)
    column = superuser.execute(
        "SELECT t.typname, a.atttypmod FROM pg_attribute a JOIN pg_type t ON t.oid = a.atttypid "
        "WHERE a.attrelid = 'm06_agents.knowledge_chunks'::regclass AND a.attname = 'embedding'"
    ).fetchone()
    # halfvec, and -1: no dimension is fixed, the set records the model's.
    assert column == ("halfvec", -1)
    gin = superuser.execute(
        "SELECT count(*) FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
        "JOIN pg_am m ON m.oid = c.relam JOIN pg_attribute a ON a.attrelid = i.indrelid "
        "AND a.attnum = ANY(i.indkey) WHERE i.indrelid = 'm06_agents.knowledge_chunks'::regclass "
        "AND m.amname = 'gin' AND a.attname = 'tsv'"
    ).fetchone()
    assert gin == (1,)
    # Two embeddings of different dimensions fit the one column.
    seed_m06(superuser, TENANT)
    [(chunk_set, source)] = superuser.execute(
        "SELECT knowledge_set_id, source_id FROM m06_agents.knowledge_chunks"
    ).fetchall()
    superuser.execute(
        "INSERT INTO m06_agents.knowledge_chunks (tenant_id, knowledge_set_id, source_id, "
        "chunk_no, text, tokens, tsv, embedding, embedding_model) VALUES (%s, %s, %s, 1, 'b', 1, "
        "to_tsvector('simple', 'b'), '[1,2,3,4,5]', 'embed-y')",
        (TENANT, chunk_set, source),
    )


def test_guard_reports_a_database_without_the_vector_extension(
    superuser: psycopg.Connection, owner_conn: Connection
) -> None:
    finding = (
        "database: extension vector missing (bootstrap creates it as the administrator; the "
        "migrate login cannot)"
    )
    assert finding not in check_database(owner_conn, MANIFEST)
    owner_conn.rollback()
    superuser.execute("DROP EXTENSION vector CASCADE")
    assert finding in check_database(owner_conn, MANIFEST)


# --- the event readers ----------------------------------------------------------------------------


def _grants_of(conn: psycopg.Connection, role: str) -> set[tuple[str, str, str | None]]:
    """Every table and column privilege ``role`` holds, anywhere in the database."""
    tables = conn.execute(
        "SELECT c.oid::regclass::text, x.privilege_type FROM pg_class c, aclexplode(c.relacl) x "
        "WHERE x.grantee = %s::regrole",
        (role,),
    ).fetchall()
    columns = conn.execute(
        "SELECT a.attrelid::regclass::text, x.privilege_type, a.attname FROM pg_attribute a, "
        "aclexplode(a.attacl) x WHERE x.grantee = %s::regrole",
        (role,),
    ).fetchall()
    return {(t, p, None) for t, p in tables} | {(t, p, c) for t, p, c in columns}


def test_m06_outbox_reader_has_no_grant_outside_its_table(superuser: psycopg.Connection) -> None:
    # The columns the reader's body names, and no grant on the whole table (oaf-api#145).
    assert _grants_of(superuser, READER) == {
        ("m06_agents.outbox", "SELECT", c) for c in ("seq", "id", "type", "xact")
    }
    assert _grants_of(superuser, EVENT_JOBS) == {
        ("m06_agents.outbox", "SELECT", "id"),
        ("m06_agents.outbox", "SELECT", "tenant_id"),
    }
    # And no application role reads the outbox at all (R38): only through A76. The API login
    # writes an event's five columns in the change's own transaction (oaf-api#47), and so does the
    # event worker's, for the ``run.run.*`` job's ``agents.test_run.completed`` (oaf-api#51) --
    # and nothing more.
    five = {
        ("m06_agents.outbox", "INSERT", c)
        for c in ("tenant_id", "type", "actor_kind", "actor_id", "payload")
    }
    assert {g for g in _grants_of(superuser, "oaf_worker") if g[0] == "m06_agents.outbox"} == five
    assert {g for g in _grants_of(superuser, "oaf_app") if g[0] == "m06_agents.outbox"} == {
        ("m06_agents.outbox", "INSERT", c)
        for c in ("tenant_id", "type", "actor_kind", "actor_id", "payload")
    }


def test_m06_event_readers_answer_ids_and_queue_through_a92(
    superuser: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    superuser.execute(
        "INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (%s, 'active')", (TENANT,)
    )
    seed_m06(superuser, TENANT)
    [(event,)] = superuser.execute("SELECT id FROM m06_agents.outbox").fetchall()
    with psycopg.connect(install.url("oaf_worker", fresh_db)) as worker:
        rows = worker.execute("SELECT * FROM m06_agents.read_outbox(0, 10)").fetchall()
        [(job,)] = worker.execute(
            "SELECT m06_agents.enqueue_event_job(%s, 'm13')", (event,)
        ).fetchall()
        worker.commit()
    assert [(r[1], r[2]) for r in rows] == [(event, "agents.agent.created")]
    # Neither is the API login's: A76 has no tenant filter, A77 finds any tenant's event by id.
    session = _credential(superuser, "session")
    for call in (
        "SELECT * FROM m06_agents.read_outbox(0, 10)",
        f"SELECT m06_agents.enqueue_event_job('{event}', 'm13')",
    ):
        with psycopg.connect(install.url("oaf_app", fresh_db)) as app:
            app.execute(SCOPE, (session, str(TENANT)))
            with pytest.raises(
                errors.InsufficientPrivilege, match="permission denied for function"
            ):
                app.execute(call)  # type: ignore[arg-type]
    queued = superuser.execute(
        "SELECT tenant_id, kind, consumer, event_id FROM oaf.jobs WHERE id = %s", (job,)
    ).fetchone()
    assert queued == (TENANT, "event", "m13", event)


# --- references and the namespace -----------------------------------------------------------------


def test_a_published_version_is_never_deleted(
    superuser: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    """A ``(tenant, agent, version)`` key resolves to one content for good: the version cannot be
    deleted -- by its owner, by the cluster administrator, or by the cascade when the API deletes
    its agent -- so it cannot be inserted again with something else in it. A version a referrer
    pins is refused by the reference's key as well; releasing the pin changes nothing.

    The other half, that the claimed grace-end purge alone does delete versions, is the purge
    tests' (``test_early_module_purges``, ``tests/m02/test_purge.py``): they empty this table."""
    conn = superuser
    ids = seed_m06(conn, TENANT)
    delete = f"DELETE FROM {SCHEMA}.agent_versions WHERE tenant_id = %s"
    for released in (False, True):
        if released:
            conn.execute(f"DELETE FROM {SCHEMA}.version_references WHERE tenant_id = %s", (TENANT,))
        with pytest.raises(errors.InsufficientPrivilege, match="never deleted"):
            conn.execute(delete, (TENANT,))
        session = _credential(conn, "session")
        conn.autocommit = False
        try:
            with conn.transaction(force_rollback=True):
                # The owner is under the wall too (FORCE), so it is scoped to see the row.
                conn.execute(f"SET LOCAL ROLE {OWNER}")
                conn.execute(SCOPE, (session, str(TENANT)))
                assert conn.execute(f"SELECT count(*) FROM {SCHEMA}.agent_versions").fetchone() == (
                    1,
                )
                with pytest.raises(errors.InsufficientPrivilege, match="never deleted"):
                    conn.execute(delete, (TENANT,))
        finally:
            conn.autocommit = True
        # The API login holds DELETE on agents, and the cascade to the versions is refused.
        with psycopg.connect(install.url("oaf_app", fresh_db)) as app:
            app.execute(SCOPE, (session, str(TENANT)))
            with pytest.raises(errors.InsufficientPrivilege, match="never deleted"):
                app.execute(f"DELETE FROM {SCHEMA}.agents WHERE id = %s", (ids["agent"],))
    # So the key is still taken, and a second content under it is refused.
    with pytest.raises(errors.UniqueViolation):
        conn.execute(
            f"INSERT INTO {SCHEMA}.agent_versions (tenant_id, agent_id, version, definition, "
            "created_by) VALUES (%s, %s, 1, '{\"other\": true}'::jsonb, 'usr_x')",
            (TENANT, ids["agent"]),
        )
    assert conn.execute(
        f"SELECT definition FROM {SCHEMA}.agent_versions WHERE tenant_id = %s", (TENANT,)
    ).fetchall() == [({},)]


def test_a_knowledge_set_outlives_the_agent_it_was_built_for(
    superuser: psycopg.Connection,
) -> None:
    """A copy may still pin it. An agent with no published version is deletable."""
    conn = superuser
    seed_m06(conn, TENANT)
    agent = conn.execute(
        f"INSERT INTO {SCHEMA}.agents (tenant_id, name, created_by) VALUES (%s, 'b', 'usr_x') "
        "RETURNING id",
        (TENANT,),
    ).fetchone()
    assert agent is not None
    knowledge_set = conn.execute(
        f"INSERT INTO {SCHEMA}.knowledge_sets (tenant_id, agent_id, source_digest, mode) "
        "VALUES (%s, %s, 'sha256:y', 'prompt') RETURNING id",
        (TENANT, agent[0]),
    ).fetchone()
    assert knowledge_set is not None
    conn.execute(f"DELETE FROM {SCHEMA}.agents WHERE id = %s", (agent[0],))
    assert conn.execute(
        f"SELECT count(*) FROM {SCHEMA}.knowledge_sets WHERE id = %s", (knowledge_set[0],)
    ).fetchone() == (1,)


# --- a chunk's source ----------------------------------------------------------------------------


def test_a_knowledge_chunk_names_a_source_of_its_own_set(superuser: psycopg.Connection) -> None:
    """A chunk's source is one its set recorded when it was built (``knowledge_set_sources``), and
    a recorded source is of the set's tenant and of the agent the set was built for.

    Refused: a chunk of a source of the set's own agent that the set did not record (the chunk's
    key); recording another tenant's source, or a source of another agent of the same tenant (the
    trigger), on INSERT and on an UPDATE that moves a row to one. The controls: the seeded chunk,
    and a source of the set's agent recorded and then chunked."""
    conn = superuser
    mine, theirs = seed_m06(conn, TENANT), seed_m06(conn, OTHER)

    def source_of(agent: uuid.UUID) -> uuid.UUID:
        row = conn.execute(
            f"INSERT INTO {SCHEMA}.knowledge_sources (tenant_id, agent_id, kind, name, body, "
            "created_by) VALUES (%s, %s, 'text', 'n', 'b', 'usr_x') RETURNING id",
            (TENANT, agent),
        ).fetchone()
        assert row is not None
        return uuid.UUID(str(row[0]))

    sibling = conn.execute(
        f"INSERT INTO {SCHEMA}.agents (tenant_id, name, created_by) VALUES (%s, 'c', 'usr_x') "
        "RETURNING id",
        (TENANT,),
    ).fetchone()
    assert sibling is not None
    unrecorded = source_of(mine["agent"])
    chunk = (
        f"INSERT INTO {SCHEMA}.knowledge_chunks (tenant_id, knowledge_set_id, source_id, "
        "chunk_no, text, tokens, tsv) VALUES (%s, %s, %s, 7, 'x', 1, to_tsvector('simple', 'x'))"
    )
    record = (
        f"INSERT INTO {SCHEMA}.knowledge_set_sources (tenant_id, knowledge_set_id, source_id, "
        "source_name) VALUES (%s, %s, %s, 'planted')"
    )
    # The same agent's source, never recorded for this set: the chunk's key refuses it.
    with pytest.raises(errors.ForeignKeyViolation, match="foreign key constraint"):
        conn.execute(chunk, (TENANT, mine["set"], unrecorded))
    with pytest.raises(errors.ForeignKeyViolation, match="foreign key constraint"):
        conn.execute(
            f"UPDATE {SCHEMA}.knowledge_chunks SET source_id = %s WHERE tenant_id = %s",
            (unrecorded, TENANT),
        )
    # Another tenant's source, and another agent's: the set cannot record either.
    for source in (theirs["source"], source_of(sibling[0])):
        with pytest.raises(errors.ForeignKeyViolation, match="source outside its agent"):
            conn.execute(record, (TENANT, mine["set"], source))
        with pytest.raises(errors.ForeignKeyViolation, match="source outside its agent"):
            conn.execute(
                f"UPDATE {SCHEMA}.knowledge_set_sources SET source_id = %s WHERE tenant_id = %s",
                (source, TENANT),
            )
    conn.execute(record, (TENANT, mine["set"], unrecorded))
    conn.execute(chunk, (TENANT, mine["set"], unrecorded))
    assert conn.execute(
        f"SELECT count(*) FROM {SCHEMA}.knowledge_chunks WHERE tenant_id = %s", (TENANT,)
    ).fetchone() == (2,)
    # A set keeps its recorded sources when a draft's source moves on.
    conn.execute(
        f"UPDATE {SCHEMA}.knowledge_sources SET agent_id = %s WHERE id = %s",
        (sibling[0], mine["source"]),
    )
    conn.execute(f"UPDATE {SCHEMA}.knowledge_chunks SET tokens = 3 WHERE tenant_id = %s", (TENANT,))


def test_no_foreign_key_leaves_the_schema(superuser: psycopg.Connection) -> None:
    rows = superuser.execute(
        "SELECT conrelid::regclass::text, confrelid::regclass::text FROM pg_constraint c "
        "JOIN pg_namespace n ON n.oid = c.connamespace WHERE c.contype = 'f' "
        "AND (n.nspname = %s OR c.confrelid IN (SELECT k.oid FROM pg_class k "
        "JOIN pg_namespace m ON m.oid = k.relnamespace WHERE m.nspname = %s))",
        (SCHEMA, SCHEMA),
    ).fetchall()
    assert rows and all(
        a.startswith(f"{SCHEMA}.") and b.startswith(f"{SCHEMA}.") for a, b in rows
    ), rows


# --- host grants (OpenAgenticFramework#55) --------------------------------------------------------

GRANTER = "usr_" + "0" * 32
INSERT_GRANT = (
    "INSERT INTO m06_agents.host_grants (tenant_id, agent_id, host, granted_by, from_run_id) "
    "VALUES (%s, %s, %s, %s, 'run_1')"
)


def test_host_grants_is_one_row_per_agent_and_host(superuser: psycopg.Connection) -> None:
    agent = seed_m06(superuser, TENANT)["agent"]
    superuser.execute(INSERT_GRANT, (TENANT, agent, "mistral.ai", GRANTER))
    with pytest.raises(errors.UniqueViolation):
        superuser.execute(INSERT_GRANT, (TENANT, agent, "mistral.ai", GRANTER))


def test_host_grants_refuses_a_host_that_is_not_lowercase(superuser: psycopg.Connection) -> None:
    agent = seed_m06(superuser, TENANT)["agent"]
    with pytest.raises(errors.CheckViolation):
        superuser.execute(INSERT_GRANT, (TENANT, agent, "Mistral.ai", GRANTER))


def _as_app(
    install: Install, fresh_db: str, credential: str, tenant: uuid.UUID = TENANT
) -> psycopg.Connection:
    app = psycopg.connect(install.url("oaf_app", fresh_db))
    app.execute(SCOPE, (credential, str(tenant)))
    return app


def test_host_grants_wall_hides_another_tenants_rows(
    superuser: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    """Review focus 5: a row of tenant A is invisible to a session of B, and B cannot write one
    naming A."""
    agent = seed_m06(superuser, TENANT)["agent"]
    seed_m06(superuser, OTHER)
    superuser.execute(INSERT_GRANT, (TENANT, agent, "a.example.test", GRANTER))
    session = _credential(superuser, "session", OTHER)
    with _as_app(install, fresh_db, session, OTHER) as app:
        assert app.execute(
            "SELECT count(*) FROM m06_agents.host_grants WHERE tenant_id = %s", (TENANT,)
        ).fetchone() == (0,)
        with pytest.raises(errors.InsufficientPrivilege, match="row-level security"):
            app.execute(INSERT_GRANT, (TENANT, agent, "b.example.test", GRANTER))


def test_a_job_reads_host_grants_and_writes_none(
    superuser: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    """Review focus 1: a trigger firing's ``job`` reads the tenant's grants, so a scheduled run
    gets its granted hosts, and can neither add nor remove one."""
    agent = seed_m06(superuser, TENANT)["agent"]
    seed_m06(superuser, OTHER)
    job = _credential(superuser, "job")
    with _as_app(install, fresh_db, job) as app:
        hosts = app.execute("SELECT host FROM m06_agents.host_grants ORDER BY host").fetchall()
        assert len(hosts) == 1, hosts
        with pytest.raises(errors.InsufficientPrivilege, match="row-level security"):
            app.execute(INSERT_GRANT, (TENANT, agent, "c.example.test", GRANTER))
    with _as_app(install, fresh_db, job) as app:
        assert app.execute("DELETE FROM m06_agents.host_grants").rowcount == 0
    assert superuser.execute(
        "SELECT count(*) FROM m06_agents.host_grants WHERE tenant_id = %s", (TENANT,)
    ).fetchone() == (1,)


def test_the_app_login_cannot_update_a_grant(
    superuser: psycopg.Connection, install: Install, fresh_db: str
) -> None:
    seed_m06(superuser, TENANT)
    session = _credential(superuser, "session")
    with _as_app(install, fresh_db, session) as app:
        with pytest.raises(errors.InsufficientPrivilege, match="permission denied for table"):
            app.execute("UPDATE m06_agents.host_grants SET from_run_id = 'run_2'")
