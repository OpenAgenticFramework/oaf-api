# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M2's deletion, restore and grace-end purge definers (A61-A63, A25-A27; oaf-api#124).

**The three lifecycle definers** follow the R21 steps of ``0002_tenancy_definers`` in the same
order, owned by ``oaf_tenancy``:

* A61 ``delete_buyer_tenant(uuid)``: a publisher deletes one of its own buyers. ``session`` or
  ``api_key``; the parent link is verified on ``oaf.tenant_links`` and the target is the row that
  link names. Inside the body, keyed on the ``delete`` lifecycle row of this transaction: the
  buyer's keys, its tombstone and, last, its credentials (M02 *The deletion transaction*, second
  form). No ctx-keyed key, purge or credential operation runs here, so the publisher's own keys
  and credentials cannot be reached through it, and every ``..._for`` callee also refuses a target
  equal to the caller's derived tenant.
* A62 ``delete_current_tenant(text)`` and A63 ``restore_current_tenant()``: a tenant acting on
  **itself**. Only an owner's ``session`` is admitted (C61): a ``session`` whose subject holds the
  ``owner`` role in the caller's derived tenant, the restore session included. There is no target
  argument at all: the tenant is ``oaf.current_tenant()``.

A62 writes the state, ``deleted_at``, ``purge_after`` (= ``deleted_at`` + 30 days), the
``purge_schedule`` row, ``oaf.tenant_links``, the ``delete`` lifecycle row and the event, and
enqueues the tombstone with ``oaf.enqueue_tenant_purge()``, whose only grantee is this owner. The
caller's key destruction and the credential revocation (last) are the service's, through M3 and M1
in the same transaction. The confirmation name is compared after trimming surrounding whitespace
from what was typed (phase 1 Review Focus 5); any other difference, case included, is
``tenant.confirmation_mismatch``.

A63 refuses after ``purge_after`` (``tenant.grace_expired``) and once the grace-end purge has
claimed the tenant. It removes the ``purge_schedule`` row, writes a ``restore`` lifecycle row and
``tenancy.tenant.restored``, and, when the deletion it undoes was made by the publisher (R39), also
``tenancy.buyer.restored`` in the publisher's tenant. A tenant signed up whose sign-up key was never
created (its ``signup`` row still ``pending_key``) gets a fresh ``create_tenant_key`` job through
``oaf.enqueue_signup_key_job`` keyed on the restore row (T16), and the result says so in
``key_job_enqueued``; otherwise the service creates the new key itself.

**Restore keeps a suspension.** ``0001_tenancy`` keeps ``suspended_at`` and ``suspended_by`` through
a deletion on purpose. A tenant restored with them set comes back ``suspended``, not ``active``:
otherwise deleting and restoring would undo an operator's or a publisher's suspension, which no
caller of these definers may do on its own.

**The grace-end purge** is owned by ``oaf_purge`` (``NOLOGIN BYPASSRLS``), the owner M1's and M3's
``purge_tenant_rows`` already have. Every table it touches here is ``FORCE`` row-level security
and the maintenance call carries no tenant credential, so a body owned by ``oaf_owner`` would match
no row and report success (oaf-api#109).

* A25 ``oaf.claim_grace_end_purge()`` returns one due tenant and marks its ``purge_schedule`` row
  claimed. Unclaimed rows go first; a row whose purge failed after its claim committed is offered
  again, oldest claim first, so one failing tenant cannot hold the others back.
* A27 ``oaf.tenant_purge_claimed(uuid)``: claimed, due, and the ``tenants`` row still ``deleted``.
* A26 ``oaf.complete_grace_end_purge(uuid)``: refused unless A27 is true; deletes the tenant's rows
  in every table of this schema (support grants, delegations, exports, the outbox, then the
  ``tenants`` and ``purge_schedule`` rows) and writes ``tenancy.tenant.purged``. M2 has no
  ``purge_tenant_rows`` of its own (contracts README, after list A row 122): its rows go here.

``purge_schedule`` gains ``claimed_at``, which ``0001_tenancy`` left to the claim definer.

Each definer is one plain string literal, because the guard reads the expected body from this
file's own text.
"""

from alembic import op

revision = "0012_deletion_definers"
down_revision = "0011_my_workspaces"
branch_labels = None
depends_on = None

SCHEMA = "m02_tenancy"

TABLE_CHANGES = (
    # Written by A25 and read by A27; NULL until the grace-end purge claims the row.
    f"ALTER TABLE {SCHEMA}.purge_schedule ADD COLUMN claimed_at timestamptz",
)

DEFINERS: tuple[str, ...] = (
    # A61 (R21, C61): a publisher deletes its own buyer. The parent link is verified under a lock
    # and the target is the row it names. Any id that is not the caller's child answers
    # tenant.not_found -- the same answer get_buyer_tenant gives, so the call does not tell a
    # publisher whether a workspace it cannot see exists. Lock order as in 0002: the authority
    # row, then the tenants row.
    """CREATE FUNCTION m02_tenancy.delete_buyer_tenant(p_buyer uuid)
RETURNS TABLE (id uuid, name text, kind text, state text, is_publisher boolean,
               has_parent boolean, purge_after timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  target uuid;
  target_parent uuid;
  target_state text;
  tenant_row uuid;
  new_op uuid;
  deleted_on timestamptz;
  grace_end timestamptz;
BEGIN
  IF NOT COALESCE(oaf.current_credential_kind() IN ('session', 'api_key'), false) THEN
    RAISE EXCEPTION 'delete_buyer_tenant: credential kind not admitted' USING ERRCODE = '42501';
  END IF;
  caller := oaf.current_tenant();
  IF caller IS NULL THEN
    RAISE EXCEPTION 'delete_buyer_tenant: no derived tenant' USING ERRCODE = '42501';
  END IF;
  IF p_buyer = caller THEN
    RAISE EXCEPTION 'delete_buyer_tenant: the target is the caller' USING ERRCODE = '42501';
  END IF;
  SELECT l.tenant_id, l.parent_id, l.state INTO target, target_parent, target_state
    FROM oaf.tenant_links l WHERE l.tenant_id = p_buyer FOR UPDATE;
  IF target IS NULL OR target_parent IS DISTINCT FROM caller OR target = caller THEN
    RAISE EXCEPTION 'tenant.not_found' USING ERRCODE = 'P0001';
  END IF;
  SELECT t.id INTO tenant_row FROM m02_tenancy.tenants t WHERE t.id = target FOR UPDATE;
  IF tenant_row IS NULL THEN
    RAISE EXCEPTION 'tenant.not_found' USING ERRCODE = 'P0001';
  END IF;
  IF target_state = 'deleted' THEN
    RAISE EXCEPTION 'tenant.invalid_state' USING ERRCODE = 'P0001';
  END IF;
  deleted_on := now();
  grace_end := deleted_on + interval '30 days';
  UPDATE m02_tenancy.tenants t
     SET state = 'deleted', deleted_at = deleted_on, purge_after = grace_end
   WHERE t.id = target;
  UPDATE oaf.tenant_links l
     SET state = 'deleted', deleted_at = deleted_on, purge_after = grace_end
   WHERE l.tenant_id = target;
  INSERT INTO m02_tenancy.purge_schedule (tenant_id, purge_after) VALUES (target, grace_end);
  INSERT INTO oaf.lifecycle_ops AS o (target_tenant_id, op, "by")
  VALUES (target, 'delete', 'publisher')
  RETURNING o.id INTO new_op;
  INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
  VALUES (gen_random_uuid(), target, 'tenancy.tenant.deleted',
          oaf.current_credential_kind(), caller::text,
          jsonb_build_object('tenant_id', target, 'deleted_at', deleted_on,
                             'purge_after', grace_end, 'by', 'publisher'));
  PERFORM oaf.destroy_tenant_keys_for(new_op);
  PERFORM oaf.enqueue_tenant_purge_for(new_op);
  -- Last: every RLS policy re-derives the tenant from a live credential row.
  PERFORM oaf.revoke_tenant_credentials_for(new_op);
  RETURN QUERY
    SELECT t.id, t.name, t.kind, t.state, t.is_publisher, t.parent_id IS NOT NULL, t.purge_after
      FROM m02_tenancy.tenants t WHERE t.id = target;
END
$$""",
    # A62 (R21, C61): a tenant deleting itself. An owner's session only; the tenant is the
    # caller's derived tenant and no argument names one.
    """CREATE FUNCTION m02_tenancy.delete_current_tenant(p_confirm_name text)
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
$$""",
    # A63 (R21, R39, T16, C61): the owner undoes the deletion within the grace. The schedule row is
    # taken by its DELETE, which locks it against a concurrent claim; a refusal below rolls it back.
    """CREATE FUNCTION m02_tenancy.restore_current_tenant()
RETURNS TABLE (id uuid, name text, kind text, state text, is_publisher boolean,
               has_parent boolean, purge_after timestamptz, key_job_enqueued boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  caller_state text;
  caller_parent uuid;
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
$$""",
    # A25 (R6, R16): one due tenant, marked claimed. SKIP LOCKED so two purge runs never take the
    # same row at once; the tenants row must still say deleted, so a schedule row that outlived
    # its deletion can never put a live workspace up for purge.
    """CREATE FUNCTION oaf.claim_grace_end_purge() RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
BEGIN
  SELECT s.tenant_id INTO target
    FROM m02_tenancy.purge_schedule s
   WHERE s.purge_after <= now()
     AND EXISTS (SELECT 1 FROM m02_tenancy.tenants t
                  WHERE t.id = s.tenant_id AND t.state = 'deleted')
   ORDER BY s.claimed_at NULLS FIRST, s.purge_after, s.tenant_id
   LIMIT 1
   FOR UPDATE OF s SKIP LOCKED;
  IF target IS NULL THEN
    RETURN NULL;
  END IF;
  UPDATE m02_tenancy.purge_schedule s SET claimed_at = now() WHERE s.tenant_id = target;
  RETURN target;
END
$$""",
    # A27 (R6, R16): what every purge_tenant_rows and oaf.purge_tenant_authority_rows asks before
    # deleting anything. A boolean about an id the caller already holds, nothing else.
    """CREATE FUNCTION oaf.tenant_purge_claimed(p_tenant uuid) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN EXISTS (
    SELECT 1
      FROM m02_tenancy.purge_schedule s
      JOIN m02_tenancy.tenants t ON t.id = s.tenant_id
     WHERE s.tenant_id = p_tenant
       AND s.claimed_at IS NOT NULL
       AND s.purge_after <= now()
       AND t.state = 'deleted'
  );
END
$$""",
    # A26 (R6, R16): the last step. Every table of this schema, child rows first, then the tenants
    # row and its schedule row; then the event, which is the one row of the tenant left behind.
    """CREATE FUNCTION oaf.complete_grace_end_purge(p_tenant uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'complete_grace_end_purge: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m02_tenancy.support_grants g WHERE g.tenant_id = p_tenant;
  DELETE FROM m02_tenancy.delegations d WHERE d.tenant_id = p_tenant;
  DELETE FROM m02_tenancy.exports e WHERE e.tenant_id = p_tenant;
  DELETE FROM m02_tenancy.outbox o WHERE o.tenant_id = p_tenant;
  DELETE FROM m02_tenancy.tenants t WHERE t.id = p_tenant;
  DELETE FROM m02_tenancy.purge_schedule s WHERE s.tenant_id = p_tenant;
  INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
  VALUES (gen_random_uuid(), p_tenant, 'tenancy.tenant.purged', 'maintenance',
          'grace_end_purge', jsonb_build_object('tenant_id', p_tenant));
END
$$""",
)

TENANCY_SIGNATURES = (
    f"{SCHEMA}.delete_buyer_tenant(uuid)",
    f"{SCHEMA}.delete_current_tenant(text)",
    f"{SCHEMA}.restore_current_tenant()",
)
PURGE_SIGNATURES = (
    "oaf.claim_grace_end_purge()",
    "oaf.tenant_purge_claimed(uuid)",
    "oaf.complete_grace_end_purge(uuid)",
)

# What the three lifecycle bodies need beyond 0002's grants, and nothing else.
TENANCY_GRANTS = (
    # The deletion record. Column by column, as 0002's UPDATE is.
    f"GRANT UPDATE (deleted_at, purge_after) ON {SCHEMA}.tenants TO oaf_tenancy",
    "GRANT UPDATE (deleted_at, purge_after) ON oaf.tenant_links TO oaf_tenancy",
    # Written by the two deletions, removed by the restore. SELECT because the restore's DELETE
    # reads the row it returns; no UPDATE, so no deletion body can move a claim or a grace end.
    f"GRANT SELECT, INSERT, DELETE ON {SCHEMA}.purge_schedule TO oaf_tenancy",
)

# The grace-end purge's owner: this schema, and only the tables A25-A27 read and A26 empties.
PURGE_GRANTS = (
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_purge",
    f"GRANT SELECT, DELETE ON {SCHEMA}.support_grants, {SCHEMA}.delegations, {SCHEMA}.exports, "
    f"{SCHEMA}.tenants TO oaf_purge",
    # The purged event goes in after the tenant's own rows are gone.
    f"GRANT SELECT, INSERT, DELETE ON {SCHEMA}.outbox TO oaf_purge",
    # The claim is the one column it writes; the UPDATE is also what its FOR UPDATE needs.
    f"GRANT SELECT, DELETE, UPDATE (claimed_at) ON {SCHEMA}.purge_schedule TO oaf_purge",
)

EXECUTE_GRANTS = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in TENANCY_SIGNATURES),
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in PURGE_SIGNATURES),
    *(f"GRANT EXECUTE ON FUNCTION {sig} TO oaf_app" for sig in TENANCY_SIGNATURES),
    # The maintenance role; the scheduled-job runner joins with oaf-api#24 (owner decision D1).
    "GRANT EXECUTE ON FUNCTION oaf.claim_grace_end_purge() TO oaf_maint",
    "GRANT EXECUTE ON FUNCTION oaf.complete_grace_end_purge(uuid) TO oaf_maint",
    "GRANT EXECUTE ON FUNCTION oaf.tenant_purge_claimed(uuid) TO oaf_maint",
)

# The momentary grant (oaf-api#21), as 0002_tenancy_definers and M18's tombstones take it.
OWNERS = (
    "GRANT oaf_tenancy, oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_tenancy",
    "GRANT CREATE ON SCHEMA oaf TO oaf_purge",
    *(f"ALTER FUNCTION {sig} OWNER TO oaf_tenancy" for sig in TENANCY_SIGNATURES),
    *(f"ALTER FUNCTION {sig} OWNER TO oaf_purge" for sig in PURGE_SIGNATURES),
    # oaf_owner as well: oaf.purge_tenant_authority_rows is owned by it and asks this first. A
    # grant made while oaf_owner still owned the function would be its own owner's privilege and
    # would go to oaf_purge with the ownership, so the new owner makes it, as
    # m01_identity/0003_owner_runs_operator_check does for A46.
    "SET ROLE oaf_purge",
    "GRANT EXECUTE ON FUNCTION oaf.tenant_purge_claimed(uuid) TO oaf_owner",
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_purge",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_tenancy",
    "REVOKE oaf_tenancy, oaf_purge FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (
        *TABLE_CHANGES,
        *DEFINERS,
        *TENANCY_GRANTS,
        *PURGE_GRANTS,
        *EXECUTE_GRANTS,
        *OWNERS,
    ):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
