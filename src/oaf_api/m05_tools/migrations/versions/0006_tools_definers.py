# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's definers (contract M05 sections 2 and 3; contracts README list A; oaf-api#39).

* **A76** ``m05_tools.read_outbox(bigint, integer)`` and **A77** ``m05_tools.enqueue_event_job(uuid,
  text)``: others consume M5's events through them (rulings R33, R38). A76 is M18's commit-safe
  reader on this module's outbox; A77 takes the tenant from this module's own event row and hands it
  to M1's ``oaf.enqueue_event_job_row`` (A92), never from the consumer.
* **A39** ``m05_tools.consume_oauth_flow(text)``: the OAuth callback, which arrives with no platform
  credential (R28). It finds the flow by the sha256 of the state, refuses an unknown, expired or
  consumed one with one error (no oracle for which), marks it consumed in this transaction (**single
  use**: the row is locked and re-read, so of two concurrent callbacks one wins) and answers the
  flow's id, connection, OAuth app, PKCE verifier handle, token endpoint and ``redirect_after``,
  with the bound ``job`` credential A95 mints for it. **Never a tenant id.**
* **A96** ``oaf.oauth_flow_binding(uuid)``: what A95 reads -- the flow's tenant, the OAuth app's
  client-secret handle and the connection's secret handle, and whether the flow was consumed in the
  current transaction. A95 refuses one that was not. In ``oaf`` (M05 *Amendments (2026-11-16,
  oaf-api#27)*); executable by A95's owner only.
* **A19** ``oaf.enqueue_oauth_refresh(uuid)`` and **A82** ``oaf.enqueue_due_oauth_refreshes()``:
  an OAuth refresh is a job keyed on the connection row (R6), for one connection on demand, or for
  every connection whose access token expires within **10 minutes**. In ``oaf`` because their
  bodies write ``oaf.jobs`` and are called by the worker with no credential; here because their
  bodies read this module's rows (phase 1 Ruling C1). One live job per connection
  (``oaf/0028_oauth_refresh_jobs``).
* ``m05_tools.purge_tenant_rows(uuid)``, replaced in place by its owner to empty the new tables.

**Owners.** A39 and A96 are owned by M5's OAuth owner (list A rows 39 and 96): ``BYPASSRLS``,
because the callback carries no tenant credential and under ``FORCE`` row-level security a
non-bypassing owner would find no flow, and bounded instead by its grants -- ``oauth_flows``,
``connections`` and ``oauth_apps``, the columns its bodies read and the two it writes, and
``EXECUTE`` on A95. A19 and A82 are owned by M5's refresh owner, for the same reason (the due scan
reads every tenant's connections with no credential): the four connection columns the scan reads,
whether the tenant is active, and ``INSERT`` of a refresh job's three columns into ``oaf.jobs``.
Neither can read a secret, an M5 table outside its list, or another job. A76 and A77 have their
per-module owners, and the purge the purge owner.

**Grants on another chain's functions**: A92 and A95 belong to M1's minting role, so ``EXECUTE`` on
each for this module's event-job owner and OAuth owner is granted in M1's chain (its revision
0039). Each owner gets ``USAGE`` here on the schemas its body
enters, without which its ``EXECUTE`` is dead letter (oaf-api#186).

Role names come from the manifest: written out, they read as foreign schema names to the
database-access lint.
"""

from alembic import op

from oaf_api.db.guard.manifest import M05_OAUTH, M05_REFRESH

revision = "0006_tools_definers"
down_revision = "0005_tools"
branch_labels = None
depends_on = None

SCHEMA = "m05_tools"
READER = SCHEMA + "_outbox_reader"
EVENT_JOBS = SCHEMA + "_event_jobs"

# A76 (R10, R33, R38), the commit-safe form: whole finished transactions only.
READ_OUTBOX = """CREATE FUNCTION m05_tools.read_outbox(p_after bigint, p_limit integer)
RETURNS TABLE (seq bigint, event_id uuid, event_type text, xact bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  horizon xid8 := LEAST(pg_snapshot_xmin(pg_current_snapshot()), pg_current_xact_id_if_assigned());
  after_xact xid8 := GREATEST(COALESCE(p_after, 0), 0)::text::xid8;
  last_xact xid8;
BEGIN
  SELECT max(e.xact) INTO last_xact
    FROM (SELECT o.xact FROM m05_tools.outbox o
           WHERE o.xact > after_xact AND o.xact < horizon
           ORDER BY o.xact, o.seq
           LIMIT LEAST(GREATEST(COALESCE(p_limit, 100), 1), 1000)) e;
  RETURN QUERY
    SELECT o.seq, o.id, o.type, o.xact::text::bigint
      FROM m05_tools.outbox o
     WHERE o.xact > after_xact AND o.xact <= last_xact
     ORDER BY o.xact, o.seq;
END
$$"""

# A77 (R33, R38): one job for this consumer and event; the tenant from this module's own row.
ENQUEUE_EVENT_JOB = """CREATE FUNCTION m05_tools.enqueue_event_job(p_event uuid, p_consumer text)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  event_tenant uuid;
BEGIN
  SELECT o.tenant_id INTO event_tenant FROM m05_tools.outbox o WHERE o.id = p_event;
  IF event_tenant IS NULL THEN
    RAISE EXCEPTION 'enqueue_event_job: no such event' USING ERRCODE = 'P0002';
  END IF;
  RETURN oaf.enqueue_event_job_row(event_tenant, p_consumer, p_event);
END
$$"""

# A39 (R28). Every refusal is the one error, so the callback is no oracle for which flows exist.
CONSUME_OAUTH_FLOW = """CREATE FUNCTION m05_tools.consume_oauth_flow(p_state text)
RETURNS TABLE (flow_id uuid, connection_id uuid, oauth_app_id uuid, pkce_verifier_id uuid,
               token_endpoint text, redirect_after text, credential text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  flow record;
BEGIN
  IF p_state IS NULL OR length(p_state) < 16 OR length(p_state) > 512 THEN
    RAISE EXCEPTION 'consume_oauth_flow: the state is not valid' USING ERRCODE = '42501';
  END IF;
  -- Locked, so a concurrent callback waits and then re-reads the row as consumed.
  SELECT f.id, f.connection_id, f.oauth_app_id, f.pkce_verifier_id, f.token_endpoint,
         f.redirect_after, f.expires_at
    INTO flow
    FROM m05_tools.oauth_flows f
   WHERE f.state_hash = encode(sha256(convert_to(p_state, 'UTF8')), 'hex')
     AND f.consumed_at IS NULL
     -- The wall clock, not the transaction's start: a callback held in a long transaction is
     -- refused once the flow's 10 minutes are up, and a flow dated in the future never binds.
     AND f.expires_at > clock_timestamp() AND f.created_at <= clock_timestamp()
     FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'consume_oauth_flow: the state is not valid' USING ERRCODE = '42501';
  END IF;
  -- Again once the lock is held: the row was read before any wait for it, and a row that did not
  -- change while it was locked is not read again, so its 10 minutes may have run out since.
  IF flow.expires_at <= clock_timestamp() THEN
    RAISE EXCEPTION 'consume_oauth_flow: the state is not valid' USING ERRCODE = '42501';
  END IF;
  UPDATE m05_tools.oauth_flows f
     SET consumed_at = clock_timestamp(), consumed_xact = pg_current_xact_id()
   WHERE f.id = flow.id;
  RETURN QUERY
    SELECT flow.id, flow.connection_id, flow.oauth_app_id, flow.pkce_verifier_id,
           flow.token_endpoint, flow.redirect_after,
           oaf.mint_bound_job_credential('oauth_flow', flow.id);
END
$$"""

# A96 (fix round 3): the flow's tenant and its two secret handles, and whether this transaction
# consumed it. A95 refuses a flow this answers false for, or one with a handle missing.
OAUTH_FLOW_BINDING = """CREATE FUNCTION oaf.oauth_flow_binding(p_flow uuid)
RETURNS TABLE (tenant_id uuid, client_secret_id uuid, connection_secret_id uuid,
               this_transaction boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN QUERY
    SELECT f.tenant_id, a.client_secret_id, c.secret_id,
           COALESCE(f.consumed_xact = pg_current_xact_id_if_assigned(), false)
      FROM m05_tools.oauth_flows f
      JOIN m05_tools.connections c ON c.tenant_id = f.tenant_id AND c.id = f.connection_id
      JOIN m05_tools.oauth_apps a ON a.tenant_id = f.tenant_id AND a.id = f.oauth_app_id
     WHERE f.id = p_flow;
END
$$"""

# A19 (R6): one OAuth connection of an active tenant, on demand. True when a job was queued, false
# when one is already queued or taken for it.
ENQUEUE_OAUTH_REFRESH = """CREATE FUNCTION oaf.enqueue_oauth_refresh(p_connection uuid)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target record;
  queued integer;
BEGIN
  IF p_connection IS NULL THEN
    RAISE EXCEPTION 'enqueue_oauth_refresh: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT c.id, c.tenant_id INTO target
    FROM m05_tools.connections c
    JOIN oaf.tenant_links l ON l.tenant_id = c.tenant_id AND l.state = 'active'
   WHERE c.id = p_connection AND c.oauth_app IS NOT NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'enqueue_oauth_refresh: no such OAuth connection' USING ERRCODE = 'P0002';
  END IF;
  INSERT INTO oaf.jobs (tenant_id, kind, connection_id)
  VALUES (target.tenant_id, 'oauth_refresh', target.id)
  ON CONFLICT (connection_id) WHERE kind = 'oauth_refresh' AND state IN ('queued', 'taken')
  DO NOTHING;
  GET DIAGNOSTICS queued = ROW_COUNT;
  RETURN queued > 0;
END
$$"""

# A82 (M05 I14): every OAuth connection of an active tenant whose access token expires within 10
# minutes, and is not waiting for a person (needs_attention), gets one job. The number queued.
ENQUEUE_DUE_OAUTH_REFRESHES = """CREATE FUNCTION oaf.enqueue_due_oauth_refreshes()
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  queued integer;
BEGIN
  INSERT INTO oaf.jobs (tenant_id, kind, connection_id)
  SELECT c.tenant_id, 'oauth_refresh', c.id
    FROM m05_tools.connections c
    JOIN oaf.tenant_links l ON l.tenant_id = c.tenant_id AND l.state = 'active'
   WHERE c.oauth_app IS NOT NULL
     AND c.status <> 'needs_attention'
     AND c.oauth_token_expires_at <= now() + interval '10 minutes'
  ON CONFLICT (connection_id) WHERE kind = 'oauth_refresh' AND state IN ('queued', 'taken')
  DO NOTHING;
  GET DIAGNOSTICS queued = ROW_COUNT;
  RETURN queued;
END
$$"""

# The grace-end purge (ruling R16), replaced in place by its owner: 0004's body plus every new
# tenant table, children before their parents.
PURGE = """CREATE OR REPLACE FUNCTION m05_tools.purge_tenant_rows(p_tenant uuid)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'purge_tenant_rows: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m05_tools.outbox o WHERE o.tenant_id = p_tenant;
  DELETE FROM m05_tools.tenant_tool_versions v WHERE v.tenant_id = p_tenant;
  DELETE FROM m05_tools.mcp_snapshots s WHERE s.tenant_id = p_tenant;
  DELETE FROM m05_tools.mcp_servers m WHERE m.tenant_id = p_tenant;
  DELETE FROM m05_tools.tenant_packages p WHERE p.tenant_id = p_tenant;
  DELETE FROM m05_tools.oauth_flows f WHERE f.tenant_id = p_tenant;
  DELETE FROM m05_tools.oauth_apps a WHERE a.tenant_id = p_tenant;
  DELETE FROM m05_tools.connections c WHERE c.tenant_id = p_tenant;
END
$$"""

READ_SIG = f"{SCHEMA}.read_outbox(bigint, integer)"
EVENT_JOB_SIG = f"{SCHEMA}.enqueue_event_job(uuid, text)"
CONSUME_SIG = f"{SCHEMA}.consume_oauth_flow(text)"
BINDING_SIG = "oaf.oauth_flow_binding(uuid)"
REFRESH_SIG = "oaf.enqueue_oauth_refresh(uuid)"
DUE_SIG = "oaf.enqueue_due_oauth_refreshes()"
SIGNATURES = (READ_SIG, EVENT_JOB_SIG, CONSUME_SIG, BINDING_SIG, REFRESH_SIG, DUE_SIG)

# Every tenant table of this module, for the purge owner.
PURGED_TABLES = (
    "connections",
    "oauth_apps",
    "oauth_flows",
    "tenant_packages",
    "tenant_tool_versions",
    "mcp_servers",
    "mcp_snapshots",
    "outbox",
)

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_worker, {READER}, {EVENT_JOBS}, {M05_OAUTH}, "
    f"{M05_REFRESH}",
    f"GRANT USAGE ON SCHEMA oaf TO {EVENT_JOBS}, {M05_OAUTH}, {M05_REFRESH}",
    # A76's owner: this one outbox. A77's: the two columns it reads of it.
    f"GRANT SELECT ON {SCHEMA}.outbox TO {READER}",
    f"GRANT SELECT (id, tenant_id) ON {SCHEMA}.outbox TO {EVENT_JOBS}",
    # A39's and A96's owner: the flow it consumes and the two handles A96 answers, nothing else.
    f"GRANT SELECT (id, tenant_id, state_hash, connection_id, oauth_app_id, pkce_verifier_id, "
    f"token_endpoint, redirect_after, created_at, expires_at, consumed_at, consumed_xact) "
    f"ON {SCHEMA}.oauth_flows TO {M05_OAUTH}",
    f"GRANT UPDATE (consumed_at, consumed_xact) ON {SCHEMA}.oauth_flows TO {M05_OAUTH}",
    f"GRANT SELECT (id, tenant_id, secret_id) ON {SCHEMA}.connections TO {M05_OAUTH}",
    f"GRANT SELECT (id, tenant_id, client_secret_id) ON {SCHEMA}.oauth_apps TO {M05_OAUTH}",
    # A19's and A82's owner: the columns the scan reads, whether the tenant is active, and a
    # refresh job's three columns.
    f"GRANT SELECT (id, tenant_id, oauth_app, status, oauth_token_expires_at) "
    f"ON {SCHEMA}.connections TO {M05_REFRESH}",
    f"GRANT SELECT (tenant_id, state) ON oaf.tenant_links TO {M05_REFRESH}",
    f"GRANT INSERT (tenant_id, kind, connection_id) ON oaf.jobs TO {M05_REFRESH}",
    # ON CONFLICT reads the columns of its arbiter index and that index's predicate.
    f"GRANT SELECT (connection_id, kind, state) ON oaf.jobs TO {M05_REFRESH}",
    # The purge owner, for purge_tenant_rows alone (it already enters the schema, 0004).
    "GRANT SELECT, DELETE ON "
    + ", ".join(f"{SCHEMA}.{t}" for t in PURGED_TABLES if t != "connections")
    + " TO oaf_purge",
    f"GRANT EXECUTE ON FUNCTION {READ_SIG}, {EVENT_JOB_SIG} TO oaf_app, oaf_worker",
    f"GRANT EXECUTE ON FUNCTION {CONSUME_SIG} TO oaf_app",
    f"GRANT EXECUTE ON FUNCTION {BINDING_SIG} TO oaf_minting",
    f"GRANT EXECUTE ON FUNCTION {REFRESH_SIG}, {DUE_SIG} TO oaf_worker",
)

# Each function handed to its owner, under the momentary grant (oaf-api#21), taken back at once.
OWNERS: tuple[str, ...] = (
    f"GRANT {READER}, {EVENT_JOBS}, {M05_OAUTH}, {M05_REFRESH} TO oaf_owner "
    "WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {READER}, {EVENT_JOBS}, {M05_OAUTH}",
    f"GRANT CREATE ON SCHEMA oaf TO {M05_OAUTH}, {M05_REFRESH}",
    f"ALTER FUNCTION {READ_SIG} OWNER TO {READER}",
    f"ALTER FUNCTION {EVENT_JOB_SIG} OWNER TO {EVENT_JOBS}",
    f"ALTER FUNCTION {CONSUME_SIG} OWNER TO {M05_OAUTH}",
    f"ALTER FUNCTION {BINDING_SIG} OWNER TO {M05_OAUTH}",
    f"ALTER FUNCTION {REFRESH_SIG} OWNER TO {M05_REFRESH}",
    f"ALTER FUNCTION {DUE_SIG} OWNER TO {M05_REFRESH}",
    f"REVOKE CREATE ON SCHEMA oaf FROM {M05_OAUTH}, {M05_REFRESH}",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {READER}, {EVENT_JOBS}, {M05_OAUTH}",
    f"REVOKE {READER}, {EVENT_JOBS}, {M05_OAUTH}, {M05_REFRESH} FROM oaf_owner",
)

# The purge, replaced in place as its owner.
REPLACEMENT: tuple[str, ...] = (
    "GRANT oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_purge",
    "SET ROLE oaf_purge",
    PURGE,
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_purge",
    "REVOKE oaf_purge FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (
        READ_OUTBOX,
        ENQUEUE_EVENT_JOB,
        CONSUME_OAUTH_FLOW,
        OAUTH_FLOW_BINDING,
        ENQUEUE_OAUTH_REFRESH,
        ENQUEUE_DUE_OAUTH_REFRESHES,
        *GRANTS,
        *OWNERS,
        *REPLACEMENT,
    ):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
