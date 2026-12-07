# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3 sign-up keys: A106, A107, A108 (contract M03 *Sign-up's key*; rulings R23, T11-T17).

A signed-up tenant is committed by ``oaf-auth``, which holds no master key and no grant on any M3
function. Its key is therefore created afterwards, by M3's key worker in ``oaf-api``, from a durable
``create_tenant_key`` job the sign-up transaction enqueued. Three definers carry that:

* **A106** ``oaf.enqueue_signup_key_job(uuid)`` — the job, keyed on the sign-up lifecycle row, from
  a row of the current transaction: the ``create`` row by ``signup``, or a ``restore`` row of a
  tenant whose sign-up row is still ``pending_key`` (T16). Owned by M1's minting role, executable
  by ``oaf_auth`` (sign-up) and ``oaf_tenancy`` (restore).
* **A107** ``m03_vault.create_signup_tenant_key(uuid, bytea, text)`` — stores the key. It takes no
  tenant argument and re-derives the tenant from the row (T17), so a key wrapped for any other
  tenant lands under this row's tenant and never opens. Single use: the row is locked ``FOR
  UPDATE``, must be ``pending_key``, and becomes ``key_created`` in the same transaction; a second
  use returns ``already_created`` rather than a unique-key error (T16).
* **A108** ``m03_vault.dequeue_tenant_key_job()`` — leases one job ``FOR UPDATE SKIP LOCKED`` and
  returns ``(lifecycle_id, tenant_id)``, the tenant read from the row and never supplied. It mints
  no credential. **Every statement of its body that reads, locks, updates or deletes ``oaf.jobs``
  names ``kind = 'create_tenant_key'``** (T17): that is what makes its owner's table-wide
  ``oaf.jobs`` privileges safe, since ``oaf.jobs`` has no row-level security and no
  application-role grant and the owner has no login, so those privileges are reachable only
  through this pinned body. (T17 words this as *every statement in that body*; the body also reads
  ``oaf.lifecycle_ops`` and ``oaf.tenant_links``, which carry no job kind, so the claim that bears
  weight is the one stated here.)

A107 is called twice in one transaction, as A71 is: once with a NULL key, which validates the row,
holds its lock and answers the tenant and the active master key id, so M3's code can build the
tenant-key associated data and wrap under the key that the same ``vault_state`` ``FOR SHARE`` lock
is holding (ADR 0016 point 3b); then with the wrapped key, which stores it. ``oaf_vault_service``
has no grant on any table, so the row and the key id can reach it only this way.

Each definer is written out whole in one string so the coverage guard reads its expected body from
this file. Errors a caller maps to an M03 code are raised with that code as the message and SQLSTATE
``P0001``; nothing else in a message names a row.
"""

from alembic import op

revision = "0004_signup_keys"
# The m03_vault chain holds only 0001_vault; 0002 and 0003 belong to oaf-api#115 and oaf-api#117
# and are not yet minted. Whichever of the three lands second moves its down_revision.
down_revision = "0001_vault"
branch_labels = None
depends_on = None

# A job is held for five minutes once leased, written as a literal in A108's body because the guard
# reads that body from this file. A lapsed lease is retaken, so a worker that dies mid-job delays
# the key and never loses it; the suite pins the retake within an hour.

DEFINERS: tuple[str, ...] = (
    # A106 (T13, T16): the job the sign-up transaction enqueues, and the fresh one a restore
    # enqueues when the key never existed. The tenant comes from the lifecycle row of this
    # transaction, never from the caller, and the job is keyed on the sign-up row in both cases, so
    # the row and the job can never name different tenants. A queued or leased job already keyed on
    # that row is answered instead of duplicated.
    """CREATE FUNCTION oaf.enqueue_signup_key_job(p_lifecycle uuid) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
  op_name text;
  by_name text;
  signup_row uuid;
  job_id uuid;
BEGIN
  SELECT o.target_tenant_id, o.op, o."by" INTO target, op_name, by_name
    FROM oaf.lifecycle_ops o
   WHERE o.id = p_lifecycle AND o.txid = pg_current_xact_id();
  IF target IS NULL THEN
    RAISE EXCEPTION 'vault.lifecycle_row_invalid' USING ERRCODE = 'P0001';
  END IF;
  IF op_name = 'create' AND by_name = 'signup' THEN
    signup_row := p_lifecycle;
  ELSIF op_name = 'restore' THEN
    SELECT o.id INTO signup_row
      FROM oaf.lifecycle_ops o
     WHERE o.target_tenant_id = target AND o.op = 'create' AND o."by" = 'signup'
       AND o.key_state = 'pending_key'
     ORDER BY o.created_at, o.id
     LIMIT 1;
  END IF;
  IF signup_row IS NULL THEN
    RAISE EXCEPTION 'vault.lifecycle_row_invalid' USING ERRCODE = 'P0001';
  END IF;
  SELECT j.id INTO job_id
    FROM oaf.jobs j
   WHERE j.kind = 'create_tenant_key' AND j.lifecycle_id = signup_row
     AND j.state IN ('queued', 'taken')
   LIMIT 1;
  IF job_id IS NOT NULL THEN
    RETURN job_id;
  END IF;
  INSERT INTO oaf.jobs (tenant_id, kind, lifecycle_id)
  VALUES (target, 'create_tenant_key', signup_row)
  RETURNING id INTO job_id;
  RETURN job_id;
END
$$""",
    # A107 (T12, T16, T17): the signed-up tenant's first key. No tenant argument: the row names the
    # tenant, and the key handed in was wrapped for whatever tenant the caller believed, so a key
    # built for another tenant is stored under this row's tenant and simply never opens. The row is
    # locked FOR UPDATE before anything else, which is what makes the fast path and the job
    # idempotent against each other: the loser re-reads the row the winner just marked and is told
    # already_created. A deleted tenant is refused even though its lifecycle rows survive a
    # self-deletion within the grace, so a late retry cannot re-key it.
    """CREATE FUNCTION m03_vault.create_signup_tenant_key(p_lifecycle uuid, p_wrapped bytea,
                                                   p_master_key text)
RETURNS TABLE (outcome text, target_tenant uuid, active_master_key text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
  row_state text;
  link_state text;
  active text;
BEGIN
  SELECT o.target_tenant_id, o.key_state INTO target, row_state
    FROM oaf.lifecycle_ops o
   WHERE o.id = p_lifecycle AND o.op = 'create' AND o."by" = 'signup'
   FOR UPDATE;
  IF target IS NULL THEN
    RAISE EXCEPTION 'vault.lifecycle_row_invalid' USING ERRCODE = 'P0001';
  END IF;
  SELECT l.state INTO link_state FROM oaf.tenant_links l WHERE l.tenant_id = target;
  IF link_state = 'deleted' THEN
    RAISE EXCEPTION 'vault.tenant_deleted' USING ERRCODE = 'P0001';
  END IF;
  IF row_state IS DISTINCT FROM 'pending_key'
     OR EXISTS (SELECT 1 FROM m03_vault.tenant_keys k WHERE k.tenant_id = target) THEN
    RETURN QUERY SELECT 'already_created'::text, target, NULL::text;
    RETURN;
  END IF;
  SELECT s.active_key_id INTO active FROM m03_vault.vault_state s WHERE s.id = 1 FOR SHARE;
  IF active IS NULL THEN
    RAISE EXCEPTION 'vault.unavailable' USING ERRCODE = 'P0001';
  END IF;
  IF p_wrapped IS NULL THEN
    RETURN QUERY SELECT NULL::text, target, active;
    RETURN;
  END IF;
  IF p_master_key IS DISTINCT FROM active THEN
    RAISE EXCEPTION 'vault.rotation_in_progress' USING ERRCODE = 'P0001';
  END IF;
  BEGIN
    -- The tenant's state is re-read by the insert itself rather than trusted from the check at
    -- the top of the body, so a deletion that commits before this statement takes its snapshot
    -- refuses the key even though that earlier check saw the tenant live. It narrows the window
    -- and does not close it: a deletion committing after this statement's snapshot still gives a
    -- deleted tenant a key. Closing it needs mutual serialisation, and FOR SHARE on
    -- oaf.tenant_links is refused to this owner, which holds SELECT and not UPDATE on it
    -- (contract M03, *Another tenant's key*, enumerates those grants). Left open deliberately
    -- and recorded on oaf-api#116 for a ruling; the grace-end purge removes such a key.
    INSERT INTO m03_vault.tenant_keys (tenant_id, key_version, master_key_id, wrapped_dek)
    SELECT target, 1, p_master_key, p_wrapped
     WHERE NOT EXISTS (SELECT 1 FROM oaf.tenant_links l
                        WHERE l.tenant_id = target AND l.state = 'deleted');
    IF NOT FOUND THEN
      RAISE EXCEPTION 'vault.tenant_deleted' USING ERRCODE = 'P0001';
    END IF;
    INSERT INTO m03_vault.tenant_key_state (tenant_id, current_key_version) VALUES (target, 1);
  EXCEPTION WHEN unique_violation THEN
    -- The row lock above orders the two callers, so this is unreachable through them; it is here
    -- so that no path can ever answer a raw unique-key error instead of already_created (T16).
    RETURN QUERY SELECT 'already_created'::text, target, active;
    RETURN;
  END;
  UPDATE oaf.lifecycle_ops o SET key_state = 'key_created' WHERE o.id = p_lifecycle;
  RETURN QUERY SELECT 'created'::text, target, active;
END
$$""",
    # A108 (T15, T17): one create_tenant_key job, leased. Every statement that touches oaf.jobs
    # names the kind, so a job of any other kind is neither leased, updated nor deleted however
    # this body is driven. A job is a candidate when it is queued, when its lease has lapsed, or
    # when there is no longer work to do for it. A candidate with work left is leased and returned;
    # one with none is deleted, or cancelled if its tenant is deleted, here rather than by the
    # worker, which holds no grant on oaf.jobs at all. A deleted tenant is terminal: the job is
    # cancelled, not retried, and the health warning ignores a cancelled job.
    """CREATE FUNCTION m03_vault.dequeue_tenant_key_job()
RETURNS TABLE (lifecycle_id uuid, tenant_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  job_id uuid;
  row_id uuid;
  target uuid;
  row_state text;
  link_state text;
BEGIN
  LOOP
    SELECT j.id, j.lifecycle_id INTO job_id, row_id
      FROM oaf.jobs j
      LEFT JOIN oaf.lifecycle_ops o ON o.id = j.lifecycle_id
     WHERE j.kind = 'create_tenant_key'
       AND j.state IN ('queued', 'taken')
       AND (j.state = 'queued'
            OR COALESCE(j.lease_until, now()) <= now()
            OR o.id IS NULL
            OR o.key_state IS DISTINCT FROM 'pending_key')
     ORDER BY j.created_at, j.id
     LIMIT 1
     FOR UPDATE OF j SKIP LOCKED;
    IF job_id IS NULL THEN
      RETURN;
    END IF;
    SELECT o.target_tenant_id, o.key_state INTO target, row_state
      FROM oaf.lifecycle_ops o WHERE o.id = row_id;
    SELECT l.state INTO link_state FROM oaf.tenant_links l WHERE l.tenant_id = target;
    IF link_state = 'deleted' THEN
      UPDATE oaf.jobs j SET state = 'cancelled', lease_until = NULL, taken_at = NULL
       WHERE j.id = job_id AND j.kind = 'create_tenant_key';
    ELSIF target IS NULL OR row_state IS DISTINCT FROM 'pending_key' THEN
      DELETE FROM oaf.jobs j WHERE j.id = job_id AND j.kind = 'create_tenant_key';
    ELSE
      UPDATE oaf.jobs j
         SET state = 'taken', taken_at = now(), lease_until = now() + interval '5 minutes'
       WHERE j.id = job_id AND j.kind = 'create_tenant_key';
      RETURN QUERY SELECT row_id, target;
      RETURN;
    END IF;
    job_id := NULL;
  END LOOP;
END
$$""",
)

SIGNATURES = (
    "oaf.enqueue_signup_key_job(uuid)",
    "m03_vault.create_signup_tenant_key(uuid, bytea, text)",
    "m03_vault.dequeue_tenant_key_job()",
)

GRANTS = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    # A107's owner gains, on top of 0001_vault's grants, the two reads and the one column write
    # T12 names: the row's key state, and the tenant's own state.
    "GRANT UPDATE (key_state) ON oaf.lifecycle_ops TO oaf_vault_lifecycle",
    "GRANT SELECT ON oaf.tenant_links TO oaf_vault_lifecycle",
    # A108's owner (T17): no login and no BYPASSRLS, so these table-wide privileges on a table
    # with no row-level security are reachable only through its one pinned body.
    "GRANT USAGE ON SCHEMA oaf, m03_vault TO oaf_vault_job_owner",
    "GRANT SELECT, DELETE ON oaf.jobs TO oaf_vault_job_owner",
    "GRANT UPDATE (state, lease_until, taken_at) ON oaf.jobs TO oaf_vault_job_owner",
    "GRANT SELECT ON oaf.lifecycle_ops, oaf.tenant_links TO oaf_vault_job_owner",
    # M3's own service login (T15): EXECUTE on these two definers and nothing else. USAGE on the
    # schema is what Postgres requires to reach a function in it; it carries no privilege on any
    # object, and this role holds no grant on any table.
    "GRANT USAGE ON SCHEMA m03_vault TO oaf_vault_service",
    "GRANT EXECUTE ON FUNCTION m03_vault.create_signup_tenant_key(uuid, bytea, text) "
    "TO oaf_vault_service",
    "GRANT EXECUTE ON FUNCTION m03_vault.dequeue_tenant_key_job() TO oaf_vault_service",
    # Sign-up enqueues as oaf_auth; M2's restore enqueues as oaf_tenancy (T16).
    "GRANT EXECUTE ON FUNCTION oaf.enqueue_signup_key_job(uuid) TO oaf_auth, oaf_tenancy",
)

# The momentary grant (oaf-api#21): oaf_owner holds ADMIN OPTION on each owner role, takes SET for
# the ownership change alone and gives it back, with CREATE on the schema for the same moment.
OWNERS = (
    "GRANT oaf_minting, oaf_vault_lifecycle, oaf_vault_job_owner TO oaf_owner "
    "WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_minting",
    "GRANT CREATE ON SCHEMA m03_vault TO oaf_vault_lifecycle, oaf_vault_job_owner",
    "ALTER FUNCTION oaf.enqueue_signup_key_job(uuid) OWNER TO oaf_minting",
    "ALTER FUNCTION m03_vault.create_signup_tenant_key(uuid, bytea, text) "
    "OWNER TO oaf_vault_lifecycle",
    "ALTER FUNCTION m03_vault.dequeue_tenant_key_job() OWNER TO oaf_vault_job_owner",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_minting",
    "REVOKE CREATE ON SCHEMA m03_vault FROM oaf_vault_lifecycle, oaf_vault_job_owner",
    "REVOKE oaf_minting, oaf_vault_lifecycle, oaf_vault_job_owner FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*DEFINERS, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
