# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A buyer does not come back under a deleted publisher (oaf-api#219).

Coordinator ruling, 2026-11-05 (option A). The last path to a live buyer under a deleted publisher,
which oaf-api#217 closed from the other side:

1. publisher P deletes its buyer B (A61), or B's owner deletes B;
2. P deletes itself -- A62's ``tenant.has_buyers`` check passes, because B is ``deleted``;
3. within B's grace, B's owner restores B (A63). A63 read B's own link row only and never looked
   at its parent, so B came back live under a deleted P, and after oaf-api#217 held P's purge for
   as long as B lived (A25 does not offer a tenant any ``tenants`` row still names as its parent).

* **A63** is ``0012``'s body plus one check, placed after the two row locks on the caller's own
  rows and the state checks, and **before** the ``purge_schedule`` DELETE that claims the grace.
  It takes ``FOR UPDATE`` on the **parent's** ``oaf.tenant_links`` row before it reads that row's
  state, which is also what closes the race: A62 holds the publisher's own authority row from
  before it looks for live buyers (``0013``, ``0014``), so whichever of the two gets that row
  first, the other reads committed state and refuses -- the restore with
  ``tenant.invalid_state``, the publisher's deletion with ``tenant.has_buyers``. Neither order
  leaves a live buyer under a deleted publisher.

  The refusal is ``tenant.invalid_state`` (409), the code M02 already gives A63 for a target that
  is not in a state that allows the call, carrying ``DETAIL = 'publisher_deleted'`` so the service
  can say **which** state refused it: the two cases are a caller's to tell apart, and the service's
  allowlist is what keeps any other database text out of the answer.

  **An absent parent link row is refused too.** A buyer whose parent has no authority row cannot
  be shown to have a live publisher, and the whole point of the check is not to come back under a
  publisher that is gone. A57 writes both copies in one transaction, so that state should not
  exist; if it does, this fails closed rather than reading "no row" as "no problem".

  **Lock order.** The parent's row is taken last, after the caller's own link and ``tenants`` rows.
  Nothing that locks the parent's row goes on to lock the buyer's: A62 locks only its own two rows
  and then *reads* its children's links, A57 locks the publisher's link row and inserts a new
  child, and A61 locks the buyer's rows and not the publisher's. So no pair of these waits both
  ways.

**The hold, reported.** ``oaf.count_purges_held_by_buyers()`` counts the due, still-``deleted``
tenants A25 passes over because some ``tenants`` row still names them as parent -- the same three
conditions A25 decides on, so the count and the skip cannot drift apart. The grace-end purge run
reads it after each run and logs it, which is what makes the hold visible to the operator instead
of a tenant whose purge quietly never happens. Owned by ``oaf_purge`` for the reason A25-A27 are:
every table it reads is ``FORCE`` row-level security and the maintenance call carries no tenant
credential, so a body owned by ``oaf_owner`` would match no row and report zero (oaf-api#109).

**Two indexes**, on ``support_grants.publisher_tenant_id`` and ``delegations.publisher_tenant_id``:
A26 deletes by that column in every buyer's tenant (``0014``) and both tables are keyed
``(tenant_id, id)``, so those two statements were sequential scans.

A63 is replaced in place, so its owner, its ``EXECUTE`` grant to ``oaf_app`` and its configuration
stay as ``0012`` set them; its pin names this revision with ``replaces`` set to ``0012``, the
revision that created it -- so a database that has not reached this one still owes ``0012``'s body
at every guard pass. Each owner writes its own functions under the momentary grant (oaf-api#21).
The indexes are written by the schema owner, which owns both tables.
"""

from alembic import op

revision = "0018_restore_needs_live_parent"
down_revision = "0017_lifecycle_event_types"
branch_labels = None
depends_on = None

SCHEMA = "m02_tenancy"

# A63 (R21, R39, T16, C61): 0012's body, refusing a buyer whose publisher is deleted.
RESTORE_CURRENT = """CREATE OR REPLACE FUNCTION m02_tenancy.restore_current_tenant()
RETURNS TABLE (id uuid, name text, kind text, state text, is_publisher boolean,
               has_parent boolean, purge_after timestamptz, key_job_enqueued boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  caller_state text;
  caller_parent uuid;
  parent_state text;
  tenant_row uuid;
  was_suspended boolean;
  grace_end timestamptz;
  claimed timestamptz;
  deleted_by text;
  back_to text;
  new_op uuid;
  key_job boolean := false;
BEGIN
  IF oaf.current_credential_kind() IS DISTINCT FROM 'session' THEN
    RAISE EXCEPTION 'restore_current_tenant: credential kind not admitted' USING ERRCODE = '42501';
  END IF;
  caller := oaf.current_tenant();
  IF caller IS NULL THEN
    RAISE EXCEPTION 'restore_current_tenant: no derived tenant' USING ERRCODE = '42501';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM oaf.memberships m
                  WHERE m.tenant_id = caller AND m.user_id = oaf.current_subject()
                    AND m.role = 'owner') THEN
    RAISE EXCEPTION 'restore_current_tenant: an owner session is required'
      USING ERRCODE = '42501';
  END IF;
  SELECT l.state, l.parent_id INTO caller_state, caller_parent
    FROM oaf.tenant_links l WHERE l.tenant_id = caller FOR UPDATE;
  SELECT t.id, t.suspended_at IS NOT NULL INTO tenant_row, was_suspended
    FROM m02_tenancy.tenants t WHERE t.id = caller FOR UPDATE;
  IF caller_state IS NULL OR tenant_row IS NULL THEN
    RAISE EXCEPTION 'tenant.not_found' USING ERRCODE = 'P0001';
  END IF;
  IF caller_state <> 'deleted' THEN
    RAISE EXCEPTION 'tenant.invalid_state' USING ERRCODE = 'P0001';
  END IF;
  -- A buyer does not come back under a deleted publisher (oaf-api#219). The parent's authority
  -- row is locked before its state is read, and A62 holds that same row from before it looks for
  -- live buyers, so the two serialise: whichever runs second reads committed state and refuses.
  -- No row at all is refused as well -- a publisher that cannot be shown to be live is the case
  -- this check exists for.
  IF caller_parent IS NOT NULL THEN
    SELECT p.state INTO parent_state
      FROM oaf.tenant_links p WHERE p.tenant_id = caller_parent FOR UPDATE;
    IF parent_state IS NULL OR parent_state = 'deleted' THEN
      RAISE EXCEPTION 'tenant.invalid_state'
        USING ERRCODE = 'P0001', DETAIL = 'publisher_deleted';
    END IF;
  END IF;
  DELETE FROM m02_tenancy.purge_schedule s WHERE s.tenant_id = caller
  RETURNING s.purge_after, s.claimed_at INTO grace_end, claimed;
  IF grace_end IS NULL OR grace_end <= now() OR claimed IS NOT NULL THEN
    RAISE EXCEPTION 'tenant.grace_expired' USING ERRCODE = 'P0001';
  END IF;
  SELECT o."by" INTO deleted_by FROM oaf.lifecycle_ops o
   WHERE o.target_tenant_id = caller AND o.op = 'delete'
   ORDER BY o.created_at DESC, o.id DESC LIMIT 1;
  back_to := CASE WHEN was_suspended THEN 'suspended' ELSE 'active' END;
  UPDATE m02_tenancy.tenants t
     SET state = back_to, deleted_at = NULL, purge_after = NULL WHERE t.id = caller;
  UPDATE oaf.tenant_links l
     SET state = back_to, deleted_at = NULL, purge_after = NULL WHERE l.tenant_id = caller;
  INSERT INTO oaf.lifecycle_ops AS o (target_tenant_id, op, "by")
  VALUES (caller, 'restore', 'self')
  RETURNING o.id INTO new_op;
  INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
  VALUES (gen_random_uuid(), caller, 'tenancy.tenant.restored', 'session', caller::text,
          jsonb_build_object('tenant_id', caller));
  IF deleted_by = 'publisher' AND caller_parent IS NOT NULL THEN
    INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
    VALUES (gen_random_uuid(), caller_parent, 'tenancy.buyer.restored', 'session',
            caller::text, jsonb_build_object('buyer_id', caller, 'restored_at', now()));
  END IF;
  IF EXISTS (SELECT 1 FROM oaf.lifecycle_ops o
              WHERE o.target_tenant_id = caller AND o.op = 'create' AND o."by" = 'signup'
                AND o.key_state = 'pending_key') THEN
    PERFORM oaf.enqueue_signup_key_job(new_op);
    key_job := true;
  END IF;
  RETURN QUERY
    SELECT t.id, t.name, t.kind, t.state, t.is_publisher, t.parent_id IS NOT NULL, t.purge_after,
           key_job
      FROM m02_tenancy.tenants t WHERE t.id = caller;
END
$$"""

# The hold A25 leaves behind, counted on A25's own three conditions: due, still deleted, and still
# some tenants row's parent. Read by the grace-end purge run, which logs it.
COUNT_HELD = """CREATE FUNCTION oaf.count_purges_held_by_buyers() RETURNS bigint
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  held bigint;
BEGIN
  SELECT count(*) INTO held
    FROM m02_tenancy.purge_schedule s
   WHERE s.purge_after <= now()
     AND EXISTS (SELECT 1 FROM m02_tenancy.tenants t
                  WHERE t.id = s.tenant_id AND t.state = 'deleted')
     AND EXISTS (SELECT 1 FROM m02_tenancy.tenants c WHERE c.parent_id = s.tenant_id);
  RETURN held;
END
$$"""

HELD_SIGNATURE = "oaf.count_purges_held_by_buyers()"

# A26 deletes by this column in every buyer's tenant (0014); both tables are keyed
# (tenant_id, id), so each of those two statements was a sequential scan.
INDEXES = (
    f"CREATE INDEX support_grants_publisher_idx ON {SCHEMA}.support_grants (publisher_tenant_id)",
    f"CREATE INDEX delegations_publisher_idx ON {SCHEMA}.delegations (publisher_tenant_id)",
)

STATEMENTS = (
    *INDEXES,
    "GRANT oaf_tenancy, oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_tenancy",
    "GRANT CREATE ON SCHEMA oaf TO oaf_purge",
    "SET ROLE oaf_tenancy",
    RESTORE_CURRENT,
    "RESET ROLE",
    "SET ROLE oaf_purge",
    COUNT_HELD,
    f"REVOKE EXECUTE ON FUNCTION {HELD_SIGNATURE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {HELD_SIGNATURE} TO oaf_maint",
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_purge",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_tenancy",
    "REVOKE oaf_tenancy, oaf_purge FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
