# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M4's providers, their model catalogue, defaults, spend limits, usage and outbox.

Contract M04 sections 1 and 2. Seven tables, every one of them behind the tenant wall:

* ``providers`` — one row per configured provider. It holds the **id of the M3 secret**, never a
  key: the value lives in M3 under purpose ``provider_key`` and reaches this process only
  inside the one call that tests it (rules 6).
* ``models`` — what the last successful key test listed, enriched from the shipped model
  table. The tenant's catalogue; ``listModels`` reads it.
* ``model_defaults`` — one row per tenant: the assistant default, the new-agent default and the
  fallback order.
* ``spend_limits`` — at most one soft limit per period (M04 open question 4, ruled 2026-10-31).
* ``spend_limit_notices`` — which (period, UTC period) a limit has already been passed in, so
  ``provider.spend_limit.passed`` is emitted once per period and not once per call.
* ``usage_records`` — one row per LLM call, from the broker (``source = 'broker'``) or from a
  platform-side key test (``source = 'platform'``). ``UNIQUE (tenant_id, call_id)`` is what makes
  ``record_usage`` idempotent on the broker's own call id (ADR 0001 rule 7).
* ``outbox`` — this module's events (ruling R10), read only through ``read_outbox``.

``usage_records`` deliberately carries **no foreign key to ``providers``**: a provider can be
deleted while the spend it produced stays on the record, which is what ``getUsage`` and a restarted
broker's running total read. ``provider.not_found`` on ``record_usage`` is a lookup in the service,
not a constraint here.

**Why ``purge_tenant_rows`` is owned by the purge owner and not by ``oaf_owner``.** Every table
here is ``FORCE`` row-level security, which binds the table's owner too, and the grace-end purge is
a maintenance call carrying no tenant credential: ``oaf.current_tenant()`` is NULL, the policy
matches no row, and an ``oaf_owner``-owned body would delete **nothing and return success**. ADR
0006 A3's purge owner bypasses the wall and holds ``SELECT, DELETE`` on these seven tables alone.
Ruled 2026-11-01 on oaf-api#9 and oaf-api#109: a definer's owner is not separable from the definer,
so the owner lands with this migration (the manifest pins every purge definer to ``oaf_purge``).

**``oaf.provider_error_rates()`` (README A31) is created here**, in the authority schema and owned
by the fleet role, because its semantic owner is this module (ADR 0010 point 2 allows an ``oaf``
function to reach into the module it belongs to). It answers one error rate per provider **kind**
over the last hour, counts only: no tenant id, no provider id and no model leaves it.

The outbox reader and event-job owner role names are built from this module's own schema name
rather than written out: the database-access lint reads every name in the file and would take the
literal ``<schema>_outbox_reader`` for a reference to a schema of that name (oaf-kernel#56). For the
same reason the prose here names other modules by number — M03, M10 — and never by schema.
"""

from alembic import op

revision = "0001_providers"
down_revision = None
branch_labels = None
depends_on = None

SCHEMA = "m04_providers"
TENANT_WALL = "tenant_id = (SELECT oaf.current_tenant())"

# Built, not written: see the module docstring.
READER = SCHEMA + "_outbox_reader"
EVENT_JOBS = SCHEMA + "_event_jobs"

KINDS = (
    "anthropic",
    "openai",
    "openrouter",
    "bedrock",
    "gemini",
    "ollama",
    "openai_compatible",
)
PROTOCOLS = ("openai_chat", "anthropic_messages", "bedrock_converse", "gemini")


def _in(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{v}'" for v in values)


# Every walled table, and the ones the grace-end purge empties (all of them).
TENANT_TABLES = (
    "providers",
    "models",
    "model_defaults",
    "spend_limits",
    "spend_limit_notices",
    "usage_records",
    "outbox",
)
PURGED_TABLES = TENANT_TABLES
# What the API login may read and write. ``usage_records`` is append-only: a usage row is a record
# of a call that happened, so nothing updates or deletes one. ``outbox`` is write-only here and
# readable solely through this module's reader definer (ruling R38).
APP_FULL = ("providers", "models", "model_defaults", "spend_limits")

TABLES: tuple[str, ...] = (
    # The migrate step has already created this module's schema (ADR 0010 point 3), so the first
    # statement here is a table and never a CREATE SCHEMA.
    f"""
    CREATE TABLE {SCHEMA}.providers (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        kind text NOT NULL CHECK (kind IN ({_in(KINDS)})),
        -- Derived from the kind (M04 section 1), stored so a route table read needs no mapping.
        protocol text NOT NULL CHECK (protocol IN ({_in(PROTOCOLS)})),
        name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
        base_url text CHECK (base_url IS NULL OR length(base_url) BETWEEN 1 AND 2048),
        region text CHECK (region IS NULL OR length(region) BETWEEN 1 AND 60),
        -- The M3 secret holding the key, or NULL for a keyless local provider. Never the key.
        secret_id uuid,
        status text NOT NULL DEFAULT 'untested'
            CHECK (status IN ('untested', 'ok', 'failing')),
        last_tested_at timestamptz,
        -- An error *code*, never provider text, which could echo a key back (M04 section 2b).
        last_test_error text CHECK (last_test_error IS NULL OR last_test_error ~ '^[a-z_.]+$'),
        created_by text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        -- A provider that has never been tested carries no outcome, and one that is `ok` carries
        -- no error: the three columns cannot disagree about what the last test said.
        CHECK ((status = 'untested') = (last_tested_at IS NULL)),
        CHECK ((status = 'failing') = (last_test_error IS NOT NULL)),
        -- The target of this module's own foreign keys, which must name the tenant as well as the
        -- id: a child row may never point at another tenant's provider.
        UNIQUE (tenant_id, id)
    )
    """,
    f"CREATE INDEX providers_by_tenant ON {SCHEMA}.providers (tenant_id, created_at, id)",
    f"""
    CREATE TABLE {SCHEMA}.models (
        tenant_id uuid NOT NULL,
        provider_id uuid NOT NULL,
        model_name text NOT NULL,
        -- The place this model held in the provider's own listing. Kept because the order is
        -- the provider's answer and the UI shows it: sorting by name would put a dated snapshot
        -- above the model it is a snapshot of.
        ordinal integer NOT NULL CHECK (ordinal >= 0),
        capabilities jsonb NOT NULL,
        context_window integer,
        embedding_dimensions integer,
        -- Price per token where known (ADR 0001 rule 9); NULL is unknown, never zero.
        price_per_input_token numeric,
        price_per_output_token numeric,
        price_per_cached_token numeric,
        refreshed_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, provider_id, model_name),
        FOREIGN KEY (tenant_id, provider_id)
            REFERENCES {SCHEMA}.providers (tenant_id, id) ON DELETE CASCADE
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.model_defaults (
        tenant_id uuid PRIMARY KEY,
        assistant_provider_id uuid,
        assistant_model text,
        new_agent_provider_id uuid,
        new_agent_model text,
        -- An ordered list of {{provider_id, model_name}}; order is the point, so not a table.
        fallback_order jsonb NOT NULL DEFAULT '[]'::jsonb,
        updated_at timestamptz NOT NULL DEFAULT now(),
        CHECK ((assistant_provider_id IS NULL) = (assistant_model IS NULL)),
        CHECK ((new_agent_provider_id IS NULL) = (new_agent_model IS NULL)),
        -- The fallback order is an array of objects, each carrying a provider_id and a
        -- model_name as strings, and that shape is the database's rule rather than the reader's
        -- trust: a row of another shape made the defaults route answer 500 with a KeyError,
        -- found by the isolation suite's planted row. ``exists`` is needed as well as
        -- ``type()``: a jsonpath filter on an absent key yields no item at all, so the type
        -- test on its own passes a row that is missing the key.
        CHECK (
            jsonb_typeof(fallback_order) = 'array'
            AND NOT fallback_order @? '$[*] ? (@.type() != "object"
                || !exists(@.provider_id) || !exists(@.model_name)
                || @.provider_id.type() != "string" || @.model_name.type() != "string")'
        )
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.spend_limits (
        tenant_id uuid NOT NULL,
        -- The primary key is what makes "at most one limit per period" the database's rule and
        -- not only the service's.
        period text NOT NULL CHECK (period IN ('day', 'month')),
        amount numeric NOT NULL CHECK (amount > 0),
        currency text NOT NULL CHECK (currency = 'USD'),
        updated_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, period)
    )
    """,
    # One row per limit per period a tenant has been warned about, ever. It grows by at most one
    # row per limit per day, it is emptied with the tenant by the purge, and nothing re-announces
    # a period: putting a limit back after removing it does not warn about a period twice.
    f"""
    CREATE TABLE {SCHEMA}.spend_limit_notices (
        tenant_id uuid NOT NULL,
        period text NOT NULL CHECK (period IN ('day', 'month')),
        -- The UTC calendar day ('2026-10-31') or month ('2026-10') the limit was passed in.
        period_key text NOT NULL CHECK (period_key ~ '^[0-9]{{4}}-[0-9]{{2}}(-[0-9]{{2}})?$'),
        passed_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, period, period_key)
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.usage_records (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        source text NOT NULL CHECK (source IN ('broker', 'platform')),
        -- The broker's per-call id: the idempotency key. NULL on a platform-side key test, which
        -- is not a call any box made.
        call_id text,
        run_id uuid,
        version_ref text,
        provider_id uuid NOT NULL,
        requested_model text,
        answered_model text,
        -- Unknown is NULL, never estimated (ADR 0001 rule 7).
        input_tokens bigint CHECK (input_tokens IS NULL OR input_tokens >= 0),
        output_tokens bigint CHECK (output_tokens IS NULL OR output_tokens >= 0),
        cached_tokens bigint CHECK (cached_tokens IS NULL OR cached_tokens >= 0),
        estimated_cost numeric,
        latency_ms integer NOT NULL CHECK (latency_ms >= 0),
        status text NOT NULL CHECK (status IN ('ok', 'error')),
        -- Untrusted labels from the box: stored, never totalled, limited or grouped on.
        label_step_id text,
        label_agent_version text,
        engine_mismatch boolean NOT NULL DEFAULT false,
        at timestamptz NOT NULL,
        -- A platform-side key test names no call, no run and no version; a broker call names all
        -- three, because they come from M1's grant and not from the box.
        CHECK ((source = 'broker') = (call_id IS NOT NULL)),
        CHECK (source = 'broker' OR (run_id IS NULL AND version_ref IS NULL)),
        UNIQUE (tenant_id, call_id)
    )
    """,
    f"CREATE INDEX usage_records_by_run ON {SCHEMA}.usage_records (tenant_id, run_id)",
    f"CREATE INDEX usage_records_by_time ON {SCHEMA}.usage_records (tenant_id, at)",
    # For A31, which sweeps the last hour across every tenant under a bypassing owner.
    f"CREATE INDEX usage_records_recent ON {SCHEMA}.usage_records (at)",
    f"""
    CREATE TABLE {SCHEMA}.outbox (
        seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        type text NOT NULL CHECK (type ~ '^provider\\.[a-z_]+\\.[a-z_]+$'),
        actor_kind text NOT NULL,
        actor_id text NOT NULL,
        payload jsonb NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
)

DEFINERS: tuple[str, ...] = (
    # A76 (ruling R38): event ids and types after a cursor; never a payload or a tenant.
    """CREATE FUNCTION m04_providers.read_outbox(p_after bigint, p_limit integer)
RETURNS TABLE (seq bigint, event_id uuid, event_type text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN QUERY
    SELECT o.seq, o.id, o.type
      FROM m04_providers.outbox o
     WHERE o.seq > COALESCE(p_after, 0)
     ORDER BY o.seq
     LIMIT LEAST(GREATEST(COALESCE(p_limit, 100), 1), 1000);
END
$$""",
    # A77 (rulings R33, R38): one job for this consumer and event; the tenant comes from this
    # module's own event row, never from the consumer.
    """CREATE FUNCTION m04_providers.enqueue_event_job(p_event uuid, p_consumer text)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  event_tenant uuid;
BEGIN
  SELECT o.tenant_id INTO event_tenant FROM m04_providers.outbox o WHERE o.id = p_event;
  IF event_tenant IS NULL THEN
    RAISE EXCEPTION 'enqueue_event_job: no such event' USING ERRCODE = 'P0002';
  END IF;
  RETURN oaf.enqueue_event_job_row(event_tenant, p_consumer, p_event);
END
$$""",
    # A31: the error rate per provider kind over the last hour, for the operator's health page.
    # Counts only -- no tenant id, no provider id, no model, no cost. A usage row whose provider
    # has since been deleted is left out: the join is what decides the kind, and nothing here
    # keeps a copy of it.
    """CREATE FUNCTION oaf.provider_error_rates()
RETURNS TABLE (provider_kind text, error_rate double precision)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN QUERY
    SELECT p.kind,
           (count(*) FILTER (WHERE u.status = 'error'))::double precision / count(*)
      FROM m04_providers.usage_records u
      JOIN m04_providers.providers p
        ON p.tenant_id = u.tenant_id AND p.id = u.provider_id
     WHERE u.at >= now() - interval '1 hour'
     GROUP BY p.kind
     ORDER BY p.kind;
END
$$""",
    # The grace-end purge of this module's tenant rows (ruling R16), maintenance only, refused
    # unless M2 has claimed the tenant's purge. Owned by the purge owner: see the module docstring.
    # models would go with its provider by cascade; it is named anyway, so the body says
    # what it empties rather than relying on a constraint to say it.
    """CREATE FUNCTION m04_providers.purge_tenant_rows(p_tenant uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'purge_tenant_rows: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m04_providers.outbox o WHERE o.tenant_id = p_tenant;
  DELETE FROM m04_providers.usage_records u WHERE u.tenant_id = p_tenant;
  DELETE FROM m04_providers.spend_limit_notices n WHERE n.tenant_id = p_tenant;
  DELETE FROM m04_providers.spend_limits l WHERE l.tenant_id = p_tenant;
  DELETE FROM m04_providers.model_defaults d WHERE d.tenant_id = p_tenant;
  DELETE FROM m04_providers.models m WHERE m.tenant_id = p_tenant;
  DELETE FROM m04_providers.providers p WHERE p.tenant_id = p_tenant;
END
$$""",
)

SIGNATURES = (
    f"{SCHEMA}.read_outbox(bigint, integer)",
    f"{SCHEMA}.enqueue_event_job(uuid, text)",
    f"{SCHEMA}.purge_tenant_rows(uuid)",
    "oaf.provider_error_rates()",
)

GRANTS: tuple[str, ...] = (
    # The default privileges already withhold EXECUTE from PUBLIC; said again for each definer.
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    f"REVOKE ALL ON SCHEMA {SCHEMA} FROM PUBLIC",
    # The API login serves every public route of this module; the worker login enters the schema
    # only to run the two event-plumbing definers and holds no privilege on any table.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_app, oaf_worker",
    "GRANT SELECT, INSERT, UPDATE, DELETE ON "
    + ", ".join(f"{SCHEMA}.{t}" for t in APP_FULL)
    + " TO oaf_app",
    # Marking a period's limit as passed is an insert; nothing un-passes one.
    f"GRANT SELECT, INSERT ON {SCHEMA}.spend_limit_notices TO oaf_app",
    # Append-only: a usage row records a call that happened.
    f"GRANT SELECT, INSERT ON {SCHEMA}.usage_records TO oaf_app",
    f"GRANT INSERT ON {SCHEMA}.outbox TO oaf_app",
    # The outbox reader (A76) and the event-job owner (A77): SELECT on this one outbox. The
    # event-job owner's USAGE on the authority schema, which its body needs to reach A92, is
    # granted by oaf/0008_event_job_schema_usage (oaf-api#186) and is not this migration's.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {READER}",
    f"GRANT SELECT ON {SCHEMA}.outbox TO {READER}",
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {EVENT_JOBS}",
    f"GRANT SELECT ON {SCHEMA}.outbox TO {EVENT_JOBS}",
    # A31's owner: the two tables its body reads, and nothing else. It aggregates across every
    # tenant, so it bypasses the wall -- which is why it returns counts and no identifiers.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_fleet",
    f"GRANT SELECT ON {SCHEMA}.usage_records, {SCHEMA}.providers TO oaf_fleet",
    # The purge owner: this module's tenant rows, for its purge_tenant_rows alone. A
    # DELETE ... WHERE tenant_id needs SELECT on the column it reads.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_purge",
    "GRANT SELECT, DELETE ON "
    + ", ".join(f"{SCHEMA}.{t}" for t in PURGED_TABLES)
    + " TO oaf_purge",
    # Who may run what.
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.read_outbox(bigint, integer) TO oaf_app, oaf_worker",
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.enqueue_event_job(uuid, text) TO oaf_app, oaf_worker",
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.purge_tenant_rows(uuid) TO oaf_maint",
    "GRANT EXECUTE ON FUNCTION oaf.provider_error_rates() TO oaf_app",
)

# The momentary grant (oaf-api#21): oaf_owner holds ADMIN OPTION on each owner role, takes SET for
# the ownership change alone and gives it back, with CREATE on the schema for the same moment.
# A31 lives in the authority schema, so the fleet role needs CREATE there and not here.
OWNERS: tuple[str, ...] = (
    f"GRANT oaf_purge, oaf_fleet, {READER}, {EVENT_JOBS} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_purge, {READER}, {EVENT_JOBS}",
    "GRANT CREATE ON SCHEMA oaf TO oaf_fleet",
    f"ALTER FUNCTION {SCHEMA}.purge_tenant_rows(uuid) OWNER TO oaf_purge",
    f"ALTER FUNCTION {SCHEMA}.read_outbox(bigint, integer) OWNER TO {READER}",
    f"ALTER FUNCTION {SCHEMA}.enqueue_event_job(uuid, text) OWNER TO {EVENT_JOBS}",
    "ALTER FUNCTION oaf.provider_error_rates() OWNER TO oaf_fleet",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_purge, {READER}, {EVENT_JOBS}",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_fleet",
    f"REVOKE oaf_purge, oaf_fleet, {READER}, {EVENT_JOBS} FROM oaf_owner",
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
