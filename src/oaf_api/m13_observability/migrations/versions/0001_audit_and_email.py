# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M13's audit streams, its outbox and the outgoing-email queue.

Contract M13 sections 1 and 2. Five tables, two of them behind the tenant wall:

* ``audit_entries`` — the tenant stream. Walled, and application roles hold **INSERT and SELECT
  only**: an entry is a record of what happened, so nobody may edit or delete one.
* ``outbox`` — this module's events (ruling R10), walled, read only through ``read_outbox``.
* ``installation_audit`` — the operator stream. No tenant column, and application roles hold
  **INSERT only**: it is readable solely through ``list_installation_audit``, which refuses anyone
  who is not the installation operator. A tenant owner cannot read it even though the API process
  writes it.
* ``outgoing_email`` — the queue. It holds **no tenant column and no link in clear**: the rendered
  body keeps the link's placeholder and the link itself is sealed (purpose ``email_link``, context
  the email id), opened once at delivery and **nulled after send or final failure**.
* ``email_delivery`` — the installation's one delivery setting, naming the sealed credential by id.

**Why ``purge_tenant_rows`` is owned by the purge owner and not by ``oaf_owner``.** The walled
tables are ``FORCE`` row-level security, which binds the table's owner too, and the grace-end purge
is a maintenance call carrying no tenant credential: ``oaf.current_tenant()`` is NULL, the policy
matches no row, and an ``oaf_owner``-owned body would delete **nothing and return success**. ADR
0006 A3's purge owner bypasses the wall and holds ``SELECT, DELETE`` on these two tables alone.
Ruled 2026-11-01 after this was raised on oaf-api#9: a definer's owner is not separable from the
definer, so the owner lands with this migration (the manifest pins every purge to ``oaf_purge``).

The outbox reader and event-job owner role names are built from this module's own schema name
rather than written out: the database-access lint reads every name in the file and would take the
literal ``<schema>_outbox_reader`` for a reference to a schema of that name (oaf-kernel#56). For the
same reason the prose here names other modules by number — M01, M02, M03 — and never by schema.
"""

from alembic import op

revision = "0001_audit_and_email"
down_revision = None
branch_labels = None
depends_on = None

SCHEMA = "m13_observability"
TENANT_WALL = "tenant_id = (SELECT oaf.current_tenant())"

# Built, not written: see the module docstring.
READER = SCHEMA + "_outbox_reader"
EVENT_JOBS = SCHEMA + "_event_jobs"

# The walled tables, and the ones the grace-end purge empties (every walled table).
TENANT_TABLES = ("audit_entries", "outbox")
PURGED_TABLES = TENANT_TABLES

TABLES: tuple[str, ...] = (
    # The migrate step has already created this module's schema (ADR 0010 point 3), so the first
    # statement here is a table and never a CREATE SCHEMA.
    f"""
    CREATE TABLE {SCHEMA}.audit_entries (
        seq bigint GENERATED ALWAYS AS IDENTITY,
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        actor_kind text NOT NULL,
        actor_id text NOT NULL,
        source text NOT NULL,
        action text NOT NULL,
        target_kind text NOT NULL,
        target_id text NOT NULL,
        before jsonb,
        after jsonb,
        at timestamptz NOT NULL,
        request_id text NOT NULL
    )
    """,
    # Newest first, by the time the change happened and then by arrival: the keyset the cursor
    # carries, so paging cannot repeat or skip a row when two entries share an instant.
    f"CREATE INDEX audit_entries_newest ON {SCHEMA}.audit_entries (tenant_id, at DESC, seq DESC)",
    f"CREATE INDEX audit_entries_request ON {SCHEMA}.audit_entries (tenant_id, request_id)",
    f"""
    CREATE TABLE {SCHEMA}.installation_audit (
        seq bigint GENERATED ALWAYS AS IDENTITY,
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        actor_kind text NOT NULL,
        actor_id text NOT NULL,
        source text NOT NULL,
        action text NOT NULL,
        target_kind text NOT NULL,
        target_id text NOT NULL,
        before jsonb,
        after jsonb,
        at timestamptz NOT NULL,
        request_id text NOT NULL
    )
    """,
    f"CREATE INDEX installation_audit_newest ON {SCHEMA}.installation_audit (at DESC, seq DESC)",
    f"""
    CREATE TABLE {SCHEMA}.outbox (
        seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        type text NOT NULL CHECK (type ~ '^observability\\.[a-z_]+\\.[a-z_]+$'),
        actor_kind text NOT NULL,
        actor_id text NOT NULL,
        payload jsonb NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    # No tenant column by design: an address that is sent a verification or a reset belongs to
    # nobody's tenant yet, and a nullable tenant cannot carry a fail-closed wall.
    f"""
    CREATE TABLE {SCHEMA}.outgoing_email (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        template text NOT NULL,
        to_address text NOT NULL,
        language text NOT NULL CHECK (language IN ('en', 'es')),
        body text NOT NULL,
        sealed_link bytea,
        state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'sent', 'failed')),
        attempts integer NOT NULL DEFAULT 0,
        last_error text,
        -- One delivery pass's claim on this message. Two passes must never both open the same
        -- sealed link, and a settled message holds no claim.
        claimed_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now(),
        sent_at timestamptz,
        CHECK (state <> 'queued' OR sent_at IS NULL),
        -- A sent or finally-failed message keeps no live sealed link.
        CHECK (state = 'queued' OR sealed_link IS NULL)
    )
    """,
    f"CREATE INDEX outgoing_email_queued ON {SCHEMA}.outgoing_email (created_at) "
    "WHERE state = 'queued'",
    f"ALTER TABLE {SCHEMA}.outgoing_email ADD CONSTRAINT outgoing_email_settled_holds_no_claim "
    "CHECK (state = 'queued' OR claimed_at IS NULL)",
    # One row, by construction: the installation has one delivery setting.
    f"""
    CREATE TABLE {SCHEMA}.email_delivery (
        only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
        configured boolean NOT NULL DEFAULT false,
        secret_id uuid,
        from_address text,
        -- NULL is "never tested", which is not "the last test failed": the operator's page says
        -- which, because telling them apart is the whole value of the field.
        last_test_ok boolean,
        updated_at timestamptz NOT NULL DEFAULT now(),
        CHECK (NOT configured OR secret_id IS NOT NULL)
    )
    """,
    f"INSERT INTO {SCHEMA}.email_delivery (only_row, configured) VALUES (true, false)",
)

DEFINERS: tuple[str, ...] = (
    # A73: the operator stream, operator only. The table itself is unreadable by every application
    # role, so this is the only way in, and it refuses anyone whose credential is not the
    # installation operator's rather than returning an empty page.
    #
    # The refusal is raised as P0001 carrying the error code, which is how a definer that serves a
    # public route tells this process what to answer. Raised as a bare privilege error it reached
    # the caller as a 500, because nothing could tell "you are not the operator" apart from "this
    # login cannot execute the function" -- and the operator's page then reported an outage.
    """CREATE FUNCTION m13_observability.list_installation_audit(p_limit integer, p_cursor text)
RETURNS TABLE (seq bigint, entry_id uuid, actor_kind text, actor_id text, source text,
               action text, target_kind text, target_id text, before jsonb, after jsonb,
               at timestamptz, request_id text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'auth.operator_required' USING ERRCODE = 'P0001';
  END IF;
  RETURN QUERY
    SELECT e.seq, e.id, e.actor_kind, e.actor_id, e.source, e.action, e.target_kind,
           e.target_id, e.before, e.after, e.at, e.request_id
      FROM m13_observability.installation_audit e
     WHERE p_cursor IS NULL OR e.seq < p_cursor::bigint
     ORDER BY e.seq DESC
     LIMIT LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200);
END
$$""",
    # A76 (ruling R38): event ids and types after a cursor; never a payload or a tenant.
    """CREATE FUNCTION m13_observability.read_outbox(p_after bigint, p_limit integer)
RETURNS TABLE (seq bigint, event_id uuid, event_type text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN QUERY
    SELECT o.seq, o.id, o.type
      FROM m13_observability.outbox o
     WHERE o.seq > COALESCE(p_after, 0)
     ORDER BY o.seq
     LIMIT LEAST(GREATEST(COALESCE(p_limit, 100), 1), 1000);
END
$$""",
    # A77 (rulings R33, R38): one job for this consumer and event; the tenant comes from this
    # module's own event row, never from the consumer.
    """CREATE FUNCTION m13_observability.enqueue_event_job(p_event uuid, p_consumer text)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  event_tenant uuid;
BEGIN
  SELECT o.tenant_id INTO event_tenant FROM m13_observability.outbox o WHERE o.id = p_event;
  IF event_tenant IS NULL THEN
    RAISE EXCEPTION 'enqueue_event_job: no such event' USING ERRCODE = 'P0002';
  END IF;
  RETURN oaf.enqueue_event_job_row(event_tenant, p_consumer, p_event);
END
$$""",
    # The grace-end purge of this module's tenant rows (ruling R16), maintenance only, refused
    # unless M2 has claimed the tenant's purge. Owned by the purge owner: see the module docstring.
    """CREATE FUNCTION m13_observability.purge_tenant_rows(p_tenant uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'purge_tenant_rows: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m13_observability.audit_entries e WHERE e.tenant_id = p_tenant;
  DELETE FROM m13_observability.outbox o WHERE o.tenant_id = p_tenant;
END
$$""",
)

SIGNATURES = (
    f"{SCHEMA}.list_installation_audit(integer, text)",
    f"{SCHEMA}.read_outbox(bigint, integer)",
    f"{SCHEMA}.enqueue_event_job(uuid, text)",
    f"{SCHEMA}.purge_tenant_rows(uuid)",
)

GRANTS: tuple[str, ...] = (
    # The default privileges already withhold EXECUTE from PUBLIC; said again for each definer.
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    f"REVOKE ALL ON SCHEMA {SCHEMA} FROM PUBLIC",
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_app, oaf_worker",
    # The tenant stream: write and read, never edit or delete. This is what makes
    # test_tenant_admin_cannot_edit_or_delete_entry a 42501 rather than a policy miss.
    f"GRANT INSERT, SELECT ON {SCHEMA}.audit_entries TO oaf_app, oaf_worker",
    # The operator stream: write only. Reading is the definer's job.
    f"GRANT INSERT ON {SCHEMA}.installation_audit TO oaf_app, oaf_worker",
    f"GRANT INSERT ON {SCHEMA}.outbox TO oaf_app, oaf_worker",
    # The email queue and its one setting row. UPDATE is needed to mark a message sent and to null
    # its sealed link; DELETE is not granted to anybody.
    f"GRANT SELECT, INSERT, UPDATE ON {SCHEMA}.outgoing_email TO oaf_app, oaf_worker",
    f"GRANT SELECT, UPDATE ON {SCHEMA}.email_delivery TO oaf_app",
    f"GRANT SELECT ON {SCHEMA}.email_delivery TO oaf_worker",
    # The outbox reader (A76): SELECT on this one outbox.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {READER}",
    f"GRANT SELECT ON {SCHEMA}.outbox TO {READER}",
    # The event-job owner (A77): the outbox. A92 is granted to it by the authority chain's
    # baseline, and the USAGE on that schema which the grant needs to be reachable at all is
    # made by oaf/0008_event_job_schema_usage (oaf-api#186). This comment used to say M1's
    # own migration granted that USAGE; it does not, and the sentence is why this definer
    # raised on every call for as long as it existed.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {EVENT_JOBS}",
    f"GRANT SELECT ON {SCHEMA}.outbox TO {EVENT_JOBS}",
    # The purge owner: this module's tenant rows, for its purge_tenant_rows alone. A
    # DELETE ... WHERE tenant_id needs SELECT on the column it reads.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_purge",
    "GRANT SELECT, DELETE ON "
    + ", ".join(f"{SCHEMA}.{t}" for t in PURGED_TABLES)
    + " TO oaf_purge",
    # Who may run what.
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.list_installation_audit(integer, text) TO oaf_app",
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.read_outbox(bigint, integer) TO oaf_app, oaf_worker",
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.enqueue_event_job(uuid, text) TO oaf_app, oaf_worker",
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.purge_tenant_rows(uuid) TO oaf_maint",
)

# The momentary grant (oaf-api#21): oaf_owner holds ADMIN OPTION on each owner role, takes SET for
# the ownership change alone and gives it back, with CREATE on the schema for the same moment.
OWNERS: tuple[str, ...] = (
    f"GRANT oaf_purge, {READER}, {EVENT_JOBS} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_purge, {READER}, {EVENT_JOBS}",
    f"ALTER FUNCTION {SCHEMA}.purge_tenant_rows(uuid) OWNER TO oaf_purge",
    f"ALTER FUNCTION {SCHEMA}.read_outbox(bigint, integer) OWNER TO {READER}",
    f"ALTER FUNCTION {SCHEMA}.enqueue_event_job(uuid, text) OWNER TO {EVENT_JOBS}",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_purge, {READER}, {EVENT_JOBS}",
    f"REVOKE oaf_purge, {READER}, {EVENT_JOBS} FROM oaf_owner",
)


def _walls() -> list[str]:
    out: list[str] = []
    for table in TENANT_TABLES:
        out += [
            f"ALTER TABLE {SCHEMA}.{table} ENABLE ROW LEVEL SECURITY",
            f"ALTER TABLE {SCHEMA}.{table} FORCE ROW LEVEL SECURITY",
            f"CREATE POLICY tenant_wall ON {SCHEMA}.{table} "
            f"USING ({TENANT_WALL}) WITH CHECK ({TENANT_WALL})",
        ]
    return out


def upgrade() -> None:
    for statement in (*TABLES, *_walls(), *DEFINERS, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
