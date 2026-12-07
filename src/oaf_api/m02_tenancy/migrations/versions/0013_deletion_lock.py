# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A62 takes the tenant's deletion lock: M2's half of A107's deleted-tenant lock (oaf-api#125).

**The race** (ruled 2026-11-01 on oaf-api#125, measured on oaf-api#116). M3's
``create_signup_tenant_key`` (A107) refuses a tenant whose ``oaf.tenant_links`` state is
``deleted`` and then inserts the key. Its owner holds ``SELECT`` and not ``UPDATE`` on that table,
so it cannot hold the row it read (``FOR SHARE`` is refused to it), and the insert re-reading the
state in its own statement only narrows the window: a self-deletion that has run A62 and not yet
committed is invisible to that statement, so the key goes in, the deletion's own key destruction
does not see it, and both commit -- a deleted tenant with a key.

**The closure, ruled:** both transactions take the same transaction-level advisory lock on the
tenant, ``pg_advisory_xact_lock(7, hashtext(<tenant uuid>::text))``. It needs no table privilege
and no new list-A row, and both bodies are guard-pinned, so the guard holds the protocol rather
than two authors remembering it. M3's revision ``0008_signup_key_lock`` is the other half and
lands in the same change: a lock taken by one side only cannot fire.

* **Class 7** is a lock space of its own. M1 uses classes 1, 2 and 4 of the two-argument form
  (users, refresh families, emails) and the kernel's idempotency lock uses the one-argument form,
  so a hash collision here can only serialise two deletions or key creations of different tenants,
  never one of those against an unrelated lock.
* **Taken before any row lock A62 takes.** A107 holds its sign-up ``lifecycle_ops`` row and then
  waits for this lock; A62 waits for this lock holding nothing, and nothing after it in the
  deletion transaction locks that sign-up row, so the two cannot wait on each other.
* **Held to the end of the deletion transaction**, so a key created by a transaction that won the
  lock is committed before the deletion's next statement takes its snapshot, and the service's
  ``M03.destroy_tenant_keys`` -- later in the same transaction -- removes it.

The body is otherwise ``0012``'s, unchanged. Replaced in place (``CREATE OR REPLACE``), so its
owner ``oaf_tenancy``, its ``EXECUTE`` grant to ``oaf_app`` and its configuration stay as ``0012``
set them; ``oaf_owner`` acts as the owner for the one statement under the momentary grant
(oaf-api#21). A61 (a publisher deleting its buyer) takes no such lock: a buyer has no sign-up row,
and A107 refuses any row that is not a ``create`` by ``signup``.
"""

from alembic import op

revision = "0013_deletion_lock"
down_revision = "0012_deletion_definers"
branch_labels = None
depends_on = None

SCHEMA = "m02_tenancy"

# A62 (R21, C61): a tenant deleting itself. An owner's session only; the tenant is the caller's
# derived tenant and no argument names one. The advisory lock is the deleted-tenant lock above.
DELETE_CURRENT = """CREATE OR REPLACE FUNCTION m02_tenancy.delete_current_tenant(
    p_confirm_name text)
RETURNS TABLE (id uuid, name text, kind text, state text, is_publisher boolean,
               has_parent boolean, purge_after timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  caller_state text;
  tenant_name text;
  deleted_on timestamptz;
  grace_end timestamptz;
BEGIN
  IF oaf.current_credential_kind() IS DISTINCT FROM 'session' THEN
    RAISE EXCEPTION 'delete_current_tenant: credential kind not admitted' USING ERRCODE = '42501';
  END IF;
  caller := oaf.current_tenant();
  IF caller IS NULL THEN
    RAISE EXCEPTION 'delete_current_tenant: no derived tenant' USING ERRCODE = '42501';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM oaf.memberships m
                  WHERE m.tenant_id = caller AND m.user_id = oaf.current_subject()
                    AND m.role = 'owner') THEN
    RAISE EXCEPTION 'delete_current_tenant: an owner session is required' USING ERRCODE = '42501';
  END IF;
  -- The deleted-tenant lock, shared with M3's A107 (the sign-up key): taken before any
  -- row lock and held to commit, so a sign-up key is either committed before this deletion reads
  -- anything or refused because it sees the deletion.
  PERFORM pg_advisory_xact_lock(7, hashtext(caller::text));
  SELECT l.state INTO caller_state FROM oaf.tenant_links l WHERE l.tenant_id = caller FOR UPDATE;
  SELECT t.name INTO tenant_name FROM m02_tenancy.tenants t WHERE t.id = caller FOR UPDATE;
  IF caller_state IS NULL OR tenant_name IS NULL THEN
    RAISE EXCEPTION 'tenant.not_found' USING ERRCODE = 'P0001';
  END IF;
  IF caller_state = 'deleted' THEN
    RAISE EXCEPTION 'tenant.invalid_state' USING ERRCODE = 'P0001';
  END IF;
  IF p_confirm_name IS NULL
     OR regexp_replace(p_confirm_name, '^[[:space:]]+|[[:space:]]+$', '', 'g')
        IS DISTINCT FROM tenant_name THEN
    RAISE EXCEPTION 'tenant.confirmation_mismatch' USING ERRCODE = 'P0001';
  END IF;
  deleted_on := now();
  grace_end := deleted_on + interval '30 days';
  UPDATE m02_tenancy.tenants t
     SET state = 'deleted', deleted_at = deleted_on, purge_after = grace_end
   WHERE t.id = caller;
  UPDATE oaf.tenant_links l
     SET state = 'deleted', deleted_at = deleted_on, purge_after = grace_end
   WHERE l.tenant_id = caller;
  INSERT INTO m02_tenancy.purge_schedule (tenant_id, purge_after) VALUES (caller, grace_end);
  INSERT INTO oaf.lifecycle_ops (target_tenant_id, op, "by") VALUES (caller, 'delete', 'self');
  INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
  VALUES (gen_random_uuid(), caller, 'tenancy.tenant.deleted', 'session', caller::text,
          jsonb_build_object('tenant_id', caller, 'deleted_at', deleted_on,
                             'purge_after', grace_end, 'by', 'owner'));
  PERFORM oaf.enqueue_tenant_purge();
  RETURN QUERY
    SELECT t.id, t.name, t.kind, t.state, t.is_publisher, t.parent_id IS NOT NULL, t.purge_after
      FROM m02_tenancy.tenants t WHERE t.id = caller;
END
$$"""

STATEMENTS = (
    "GRANT oaf_tenancy TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_tenancy",
    "SET ROLE oaf_tenancy",
    DELETE_CURRENT,
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_tenancy",
    "REVOKE oaf_tenancy FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
