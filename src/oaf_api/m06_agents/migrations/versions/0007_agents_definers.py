# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's event definers and its purge over the phase 3 tables (oaf-api#45; contracts README list A).

* **A76** ``m06_agents.read_outbox(bigint, integer)`` and **A77**
  ``m06_agents.enqueue_event_job(uuid, text)``: others consume M6's events through them (rulings
  R33, R38; in phase 3 the audit trail and the screens, kept for M14 in phase 5). A76 is the
  commit-safe reader on this module's outbox, whole finished transactions only; A77 takes the tenant
  from this module's own event row and hands it to M1's ``oaf.enqueue_event_job_row`` (A92), never
  from the consumer.
* ``m06_agents.purge_tenant_rows(uuid)``, replaced in place by its owner to empty the new tables,
  children before their parents. ``version_references`` goes first: its key to ``agent_versions``
  refuses to let a referenced version go, which is right for every caller but the purge.

**Who calls them.** The event worker alone, which reads across tenants, so ``EXECUTE`` on both goes
to ``oaf_worker`` and never to ``oaf_app``: no API path calls either, and the application login
would otherwise read other tenants' event ids and types through A76, and through A77 queue a job
from another tenant's event and learn whether an event id exists.

**Owners.** A76 and A77 have this module's reader and event-job owners: A76's holds ``SELECT`` on
the outbox and nothing else, A77's the two columns of it it reads. The purge has the purge owner,
which bypasses the wall and holds ``SELECT, DELETE`` on this module's tenant tables alone.

**A92 is M1's**, so ``EXECUTE`` on it for this module's event-job owner, and that owner's ``USAGE``
on the authority schema, are granted in M1's chain (``0040_agents_event_jobs``), which runs before
this one. Each owner gets ``USAGE`` on this schema here, without which its ``EXECUTE`` is dead
letter (oaf-api#186).
"""

from alembic import op

revision = "0007_agents_definers"
down_revision = "0006_agents_phase3"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"
READER = SCHEMA + "_outbox_reader"
EVENT_JOBS = SCHEMA + "_event_jobs"

# A76 (R10, R33, R38), the commit-safe form: whole finished transactions only.
READ_OUTBOX = """CREATE FUNCTION m06_agents.read_outbox(p_after bigint, p_limit integer)
RETURNS TABLE (seq bigint, event_id uuid, event_type text, xact bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  horizon xid8 := LEAST(pg_snapshot_xmin(pg_current_snapshot()), pg_current_xact_id_if_assigned());
  after_xact xid8 := GREATEST(COALESCE(p_after, 0), 0)::text::xid8;
  last_xact xid8;
BEGIN
  SELECT max(e.xact) INTO last_xact
    FROM (SELECT o.xact FROM m06_agents.outbox o
           WHERE o.xact > after_xact AND o.xact < horizon
           ORDER BY o.xact, o.seq
           LIMIT LEAST(GREATEST(COALESCE(p_limit, 100), 1), 1000)) e;
  RETURN QUERY
    SELECT o.seq, o.id, o.type, o.xact::text::bigint
      FROM m06_agents.outbox o
     WHERE o.xact > after_xact AND o.xact <= last_xact
     ORDER BY o.xact, o.seq;
END
$$"""

# A77 (R33, R38): one job for this consumer and event; the tenant from this module's own row.
ENQUEUE_EVENT_JOB = """CREATE FUNCTION m06_agents.enqueue_event_job(p_event uuid, p_consumer text)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  event_tenant uuid;
BEGIN
  SELECT o.tenant_id INTO event_tenant FROM m06_agents.outbox o WHERE o.id = p_event;
  IF event_tenant IS NULL THEN
    RAISE EXCEPTION 'enqueue_event_job: no such event' USING ERRCODE = 'P0002';
  END IF;
  RETURN oaf.enqueue_event_job_row(event_tenant, p_consumer, p_event);
END
$$"""

# The grace-end purge (ruling R16), replaced in place by its owner: 0005's body plus every new
# tenant table, children before their parents.
PURGE = """CREATE OR REPLACE FUNCTION m06_agents.purge_tenant_rows(p_tenant uuid)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'purge_tenant_rows: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m06_agents.outbox o WHERE o.tenant_id = p_tenant;
  DELETE FROM m06_agents.version_references r WHERE r.tenant_id = p_tenant;
  DELETE FROM m06_agents.agent_test_results r WHERE r.tenant_id = p_tenant;
  DELETE FROM m06_agents.agent_tests t WHERE t.tenant_id = p_tenant;
  DELETE FROM m06_agents.agent_test_snapshots s WHERE s.tenant_id = p_tenant;
  DELETE FROM m06_agents.notes n WHERE n.tenant_id = p_tenant;
  DELETE FROM m06_agents.knowledge_chunks c WHERE c.tenant_id = p_tenant;
  DELETE FROM m06_agents.knowledge_set_sources k WHERE k.tenant_id = p_tenant;
  DELETE FROM m06_agents.knowledge_sets k WHERE k.tenant_id = p_tenant;
  DELETE FROM m06_agents.knowledge_sources k WHERE k.tenant_id = p_tenant;
  DELETE FROM m06_agents.thread_messages m WHERE m.tenant_id = p_tenant;
  DELETE FROM m06_agents.threads t WHERE t.tenant_id = p_tenant;
  DELETE FROM m06_agents.edit_locks l WHERE l.tenant_id = p_tenant;
  DELETE FROM m06_agents.agent_versions v WHERE v.tenant_id = p_tenant;
  DELETE FROM m06_agents.agents a WHERE a.tenant_id = p_tenant;
END
$$"""

READ_SIG = f"{SCHEMA}.read_outbox(bigint, integer)"
EVENT_JOB_SIG = f"{SCHEMA}.enqueue_event_job(uuid, text)"
SIGNATURES = (READ_SIG, EVENT_JOB_SIG)

# The tenant tables this revision's purge adds (0005 granted the purge owner the slice's five).
PURGED_TABLES = (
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
)

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_worker, {READER}, {EVENT_JOBS}",
    # A76's owner: this one outbox. A77's: the two columns it reads of it.
    f"GRANT SELECT ON {SCHEMA}.outbox TO {READER}",
    f"GRANT SELECT (id, tenant_id) ON {SCHEMA}.outbox TO {EVENT_JOBS}",
    # The purge owner, for purge_tenant_rows alone (it already enters the schema, 0005).
    "GRANT SELECT, DELETE ON "
    + ", ".join(f"{SCHEMA}.{t}" for t in PURGED_TABLES)
    + " TO oaf_purge",
    # The event worker's login alone calls either: A76 reads every tenant's outbox, and A77 finds
    # an event of any tenant by its id. Granted to the application login, A76 would hand out other
    # tenants' event ids and types, and A77 would queue a job from another tenant's event and
    # answer whether an event id exists.
    f"GRANT EXECUTE ON FUNCTION {READ_SIG}, {EVENT_JOB_SIG} TO oaf_worker",
)

# Each function handed to its owner, under the momentary grant (oaf-api#21), taken back at once.
OWNERS: tuple[str, ...] = (
    f"GRANT {READER}, {EVENT_JOBS} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {READER}, {EVENT_JOBS}",
    f"ALTER FUNCTION {READ_SIG} OWNER TO {READER}",
    f"ALTER FUNCTION {EVENT_JOB_SIG} OWNER TO {EVENT_JOBS}",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {READER}, {EVENT_JOBS}",
    f"REVOKE {READER}, {EVENT_JOBS} FROM oaf_owner",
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
    for statement in (READ_OUTBOX, ENQUEUE_EVENT_JOB, *GRANTS, *OWNERS, *REPLACEMENT):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
