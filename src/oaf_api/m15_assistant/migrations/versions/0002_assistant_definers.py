# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M15's event definers and its purge (oaf-api#52; contracts README list A).

* **A76** ``m15_assistant.read_outbox(bigint, integer)`` and **A77**
  ``m15_assistant.enqueue_event_job(uuid, text)``: others consume M15's events through them
  (rulings R10, R33, R38). A76 is the commit-safe reader, whole finished transactions only; A77
  takes the tenant from this module's own event row and hands it to M1's
  ``oaf.enqueue_event_job_row`` (A92), never from the consumer.
* ``m15_assistant.purge_tenant_rows(uuid)``: the grace-end purge of this module's rows, children
  before their parents, refused unless M2 has claimed the tenant's purge.

**Who calls them.** A76 and A77: the event worker alone, which reads across tenants, so
``EXECUTE`` on both goes to ``oaf_worker`` and never to ``oaf_app``. The purge: the maintenance
role and the files-maintenance login that runs the grace-end purge, as M5's and M6's.

**Owners.** A76 and A77 have this module's reader and event-job owners: A76's holds ``SELECT`` on
the outbox and nothing else, A77's the two columns of it it reads. The purge has the purge owner,
which bypasses the wall and holds ``SELECT, DELETE`` on this module's tenant tables alone.

**A92 is M1's**, so ``EXECUTE`` on it for this module's event-job owner, and that owner's ``USAGE``
on the authority schema, are granted in M1's chain (``0043_assistant_event_jobs``), which runs
before this one.
"""

from alembic import op

from oaf_api.db.guard.manifest import FILES_MAINTENANCE

revision = "0002_assistant_definers"
down_revision = "0001_assistant"
branch_labels = None
depends_on = None

SCHEMA = "m15_assistant"
READER = SCHEMA + "_outbox_reader"
EVENT_JOBS = SCHEMA + "_event_jobs"
LOGIN = FILES_MAINTENANCE

# A76 (R10, R33, R38), the commit-safe form: whole finished transactions only.
READ_OUTBOX = """CREATE FUNCTION m15_assistant.read_outbox(p_after bigint, p_limit integer)
RETURNS TABLE (seq bigint, event_id uuid, event_type text, xact bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  horizon xid8 := LEAST(pg_snapshot_xmin(pg_current_snapshot()), pg_current_xact_id_if_assigned());
  after_xact xid8 := GREATEST(COALESCE(p_after, 0), 0)::text::xid8;
  last_xact xid8;
BEGIN
  SELECT max(e.xact) INTO last_xact
    FROM (SELECT o.xact FROM m15_assistant.outbox o
           WHERE o.xact > after_xact AND o.xact < horizon
           ORDER BY o.xact, o.seq
           LIMIT LEAST(GREATEST(COALESCE(p_limit, 100), 1), 1000)) e;
  RETURN QUERY
    SELECT o.seq, o.id, o.type, o.xact::text::bigint
      FROM m15_assistant.outbox o
     WHERE o.xact > after_xact AND o.xact <= last_xact
     ORDER BY o.xact, o.seq;
END
$$"""

# A77 (R33, R38): one job for this consumer and event; the tenant from this module's own row.
ENQUEUE_EVENT_JOB = """CREATE FUNCTION m15_assistant.enqueue_event_job(
  p_event uuid, p_consumer text
) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  event_tenant uuid;
BEGIN
  SELECT o.tenant_id INTO event_tenant FROM m15_assistant.outbox o WHERE o.id = p_event;
  IF event_tenant IS NULL THEN
    RAISE EXCEPTION 'enqueue_event_job: no such event' USING ERRCODE = 'P0002';
  END IF;
  RETURN oaf.enqueue_event_job_row(event_tenant, p_consumer, p_event);
END
$$"""

# The grace-end purge (ruling R16), children before their parents.
PURGE = """CREATE FUNCTION m15_assistant.purge_tenant_rows(p_tenant uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'purge_tenant_rows: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m15_assistant.outbox o WHERE o.tenant_id = p_tenant;
  DELETE FROM m15_assistant.changes c WHERE c.tenant_id = p_tenant;
  DELETE FROM m15_assistant.turns t WHERE t.tenant_id = p_tenant;
  DELETE FROM m15_assistant.conversations c WHERE c.tenant_id = p_tenant;
  DELETE FROM m15_assistant.onboarding_profiles p WHERE p.tenant_id = p_tenant;
END
$$"""

READ_SIG = f"{SCHEMA}.read_outbox(bigint, integer)"
EVENT_JOB_SIG = f"{SCHEMA}.enqueue_event_job(uuid, text)"
PURGE_SIG = f"{SCHEMA}.purge_tenant_rows(uuid)"
SIGNATURES = (READ_SIG, EVENT_JOB_SIG, PURGE_SIG)

PURGED_TABLES = ("onboarding_profiles", "conversations", "turns", "changes", "outbox")

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    # The purge's callers enter the schema too: the maintenance role holds every owner role,
    # and the files-maintenance login runs the grace-end purge.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {READER}, {EVENT_JOBS}, oaf_purge, {LOGIN}",
    # A76's owner: this one outbox. A77's: the two columns it reads of it.
    f"GRANT SELECT ON {SCHEMA}.outbox TO {READER}",
    f"GRANT SELECT (id, tenant_id) ON {SCHEMA}.outbox TO {EVENT_JOBS}",
    # The purge owner: this module's tenant rows, for its purge_tenant_rows alone.
    "GRANT SELECT, DELETE ON "
    + ", ".join(f"{SCHEMA}.{t}" for t in PURGED_TABLES)
    + " TO oaf_purge",
    # The event worker's login alone calls A76 and A77: A76 reads every tenant's outbox, and A77
    # finds an event of any tenant by its id.
    f"GRANT EXECUTE ON FUNCTION {READ_SIG}, {EVENT_JOB_SIG} TO oaf_worker",
)

# Each function handed to its owner, under the momentary grant (oaf-api#21), taken back at once.
# The purge's owner grants its EXECUTE itself, since a grant made while oaf_owner still owned the
# function would go with the ownership.
OWNERS: tuple[str, ...] = (
    f"GRANT {READER}, {EVENT_JOBS}, oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {READER}, {EVENT_JOBS}, oaf_purge",
    f"ALTER FUNCTION {READ_SIG} OWNER TO {READER}",
    f"ALTER FUNCTION {EVENT_JOB_SIG} OWNER TO {EVENT_JOBS}",
    f"ALTER FUNCTION {PURGE_SIG} OWNER TO oaf_purge",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {READER}, {EVENT_JOBS}, oaf_purge",
    "SET ROLE oaf_purge",
    f"GRANT EXECUTE ON FUNCTION {PURGE_SIG} TO oaf_maint, {LOGIN}",
    "RESET ROLE",
    f"REVOKE {READER}, {EVENT_JOBS}, oaf_purge FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (READ_OUTBOX, ENQUEUE_EVENT_JOB, PURGE, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
