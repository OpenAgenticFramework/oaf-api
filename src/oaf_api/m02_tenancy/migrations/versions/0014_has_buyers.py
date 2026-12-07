# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A publisher with live buyers cannot delete itself; its purge clears what names it (oaf-api#217).

the maintainer, 2026-11-04 (OpenAgenticFramework#194, option A), now in M02 section 2:
``delete_current_tenant`` refuses 409 ``tenant.has_buyers`` while any buyer whose ``parent_id`` is
the caller's tenant is not ``deleted``. Before this a publisher with buyers could delete itself, and
its grace-end purge then failed for good on the ``tenants.parent_id`` foreign key, so its rows
outlived the grace.

* **A62** is ``0013``'s body plus one check. The check reads ``oaf.tenant_links`` **after** the
  ``FOR UPDATE`` on the caller's own authority row. A57 ``create_buyer_tenant`` takes that same row
  lock before it inserts the child (``0002``), so the two serialise without a new lock: a buyer
  committed first is seen by this statement, which takes its snapshot after the lock is granted,
  and a buyer started after waits for the deletion and then reads the publisher as ``deleted``.
  A ``suspended`` buyer is live: only ``deleted`` lets the publisher go.
* **A26** also deletes the support grants and delegations in other tenants that name the purged
  publisher (``publisher_tenant_id``), as M02 now says. With A25 below, a buyer's own purge has
  already removed its rows by ``tenant_id`` before the publisher is offered, so today these two
  statements match nothing; they keep the rule in the body that owns it, not in A25's ordering.
* **A25** does not offer a tenant that is still some row's ``parent_id``. A buyer deleted before
  its publisher is due first, but a buyer whose purge failed after its claim goes behind the
  unclaimed rows (``0012``), so the publisher could come up first and fail on the foreign key at
  every run. It now waits until its buyers' rows are gone, and is offered then.

All three are replaced in place (``CREATE OR REPLACE``), so owners, ``EXECUTE`` grants and
configuration stay as ``0012`` set them; their pins name this revision with ``replaces`` set to the
revision that shipped in v0.2.0. Each owner writes its own functions under the momentary grant
(oaf-api#21).
"""

from alembic import op

revision = "0014_has_buyers"
down_revision = "0013_deletion_lock"
branch_labels = None
depends_on = None

SCHEMA = "m02_tenancy"

# A62 (R21, C61): 0013's body, refusing a publisher whose buyers are not all deleted.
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
  -- A publisher deletes its live buyers first (the maintainer, 2026-11-04). Read after the
  -- authority row
  -- lock above, which A57 also takes before it inserts a child, so a buyer created mid-delete
  -- is either committed and seen here or made to wait and then refused on the deleted state.
  IF EXISTS (SELECT 1 FROM oaf.tenant_links c
              WHERE c.parent_id = caller AND c.state <> 'deleted') THEN
    RAISE EXCEPTION 'tenant.has_buyers' USING ERRCODE = 'P0001';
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

# A25 (R6, R16): 0012's body; a tenant some row still names as its parent is not due yet.
CLAIM_PURGE = """CREATE OR REPLACE FUNCTION oaf.claim_grace_end_purge() RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
BEGIN
  SELECT s.tenant_id INTO target
    FROM m02_tenancy.purge_schedule s
   WHERE s.purge_after <= now()
     AND EXISTS (SELECT 1 FROM m02_tenancy.tenants t
                  WHERE t.id = s.tenant_id AND t.state = 'deleted')
     AND NOT EXISTS (SELECT 1 FROM m02_tenancy.tenants c WHERE c.parent_id = s.tenant_id)
   ORDER BY s.claimed_at NULLS FIRST, s.purge_after, s.tenant_id
   LIMIT 1
   FOR UPDATE OF s SKIP LOCKED;
  IF target IS NULL THEN
    RETURN NULL;
  END IF;
  UPDATE m02_tenancy.purge_schedule s SET claimed_at = now() WHERE s.tenant_id = target;
  RETURN target;
END
$$"""

# A26 (R6, R16): 0012's body, plus the rows in buyers' tenants that name the purged publisher.
COMPLETE_PURGE = """CREATE OR REPLACE FUNCTION oaf.complete_grace_end_purge(p_tenant uuid)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'complete_grace_end_purge: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m02_tenancy.support_grants g WHERE g.tenant_id = p_tenant;
  DELETE FROM m02_tenancy.delegations d WHERE d.tenant_id = p_tenant;
  -- The rows in its buyers' tenants that name this publisher (M02, the maintainer 2026-11-04).
  DELETE FROM m02_tenancy.support_grants g WHERE g.publisher_tenant_id = p_tenant;
  DELETE FROM m02_tenancy.delegations d WHERE d.publisher_tenant_id = p_tenant;
  DELETE FROM m02_tenancy.exports e WHERE e.tenant_id = p_tenant;
  DELETE FROM m02_tenancy.outbox o WHERE o.tenant_id = p_tenant;
  DELETE FROM m02_tenancy.tenants t WHERE t.id = p_tenant;
  DELETE FROM m02_tenancy.purge_schedule s WHERE s.tenant_id = p_tenant;
  INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
  VALUES (gen_random_uuid(), p_tenant, 'tenancy.tenant.purged', 'maintenance',
          'grace_end_purge', jsonb_build_object('tenant_id', p_tenant));
END
$$"""

STATEMENTS = (
    "GRANT oaf_tenancy, oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_tenancy",
    "GRANT CREATE ON SCHEMA oaf TO oaf_purge",
    "SET ROLE oaf_tenancy",
    DELETE_CURRENT,
    "RESET ROLE",
    "SET ROLE oaf_purge",
    CLAIM_PURGE,
    COMPLETE_PURGE,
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
