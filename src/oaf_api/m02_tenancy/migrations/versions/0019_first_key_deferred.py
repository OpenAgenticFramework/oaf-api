# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The first workspace's tenant key is deferred, as a signed-up tenant's is (oaf-api#242).

Coordinator ruling on oaf-api#277 (2026-11-05), option A. ``createFirstAdmin`` used to create the
first workspace's tenant key inside its own transaction, through M3's ``create_tenant_key_for``,
and M3's vault refuses every key operation until a master key is active. The master key is setup
**step 3**, which needs the first admin's session, so on a real first boot that call answered 503
``vault.unavailable`` and the first admin could never be created. Now the first workspace is
written exactly as a signed-up one is: its ``create`` lifecycle row is ``pending_key``, a durable
``create_tenant_key`` job is enqueued in the same transaction, and M3's key worker stores version 1
once a master key exists. Step order, contract text and the setup screens are unchanged.

Three of this module's definers change, each replaced in place, so owner, grants and configuration
stay as their creating revisions set them:

* **A56** ``create_personal_tenant``. The ``create`` row is ``pending_key`` on **both** of its
  branches -- ``signup`` and ``setup`` are the only two values ``by_name`` can take -- and the
  ``setup`` branch enqueues the key job itself, through A106, which this owner (``oaf_tenancy``) is
  already granted for the restore path. The ``signup`` branch is unchanged: ``oaf-auth`` enqueues
  its own job right after this call, as before. Doing it inside the body on the ``setup`` branch
  means ``oaf_app`` needs no new ``EXECUTE``, and a first workspace can never commit without the
  job that keys it. The job is keyed on this row, which A106 reads back from the current
  transaction (``txid = pg_current_xact_id()``), so no caller can point it at another tenant.
* **A141** ``my_workspaces`` and **A63** ``restore_current_tenant`` read "this tenant's key is still
  pending" off the ``create`` row, and named ``by = 'signup'`` because only a sign-up could be
  pending. Each now names ``by IN ('signup', 'setup')``: A141 so the first workspace reads
  ``setting_up`` until its key exists, like a signed-up one, rather than ``active`` with no key; and
  A63 so a first workspace deleted and restored before its key exists gets a fresh key job instead
  of coming back keyless for good (the deletion cancels the job it had, A108).

The companion revisions: ``oaf/0018_setup_key_pending`` widens ``oaf.lifecycle_ops``'s CHECK so a
``setup`` row may carry a key state, M3's ``0012_setup_key_worker`` lets A106 and A107 accept a
``setup`` row, and M1's ``0019_first_admin_rows`` widens ``oaf.login_memberships`` the same way.

**A pin for each names this revision with ``replaces``** -- for A56 and A141 their creating
revision; for A63 both ``0012`` and ``0018``, so a database upgraded from either release still owes
the body it actually holds at every guard pass before this one runs. Each body is written out whole
in a plain string because the guard reads its expected body from this file's text.
"""

from alembic import op

revision = "0019_first_key_deferred"
down_revision = "0018_restore_needs_live_parent"
branch_labels = None
depends_on = None

SCHEMA = "m02_tenancy"

# A56 (R21, R36, C61): 0002's body, with the first workspace's key deferred (oaf-api#242).
CREATE_PERSONAL = """CREATE OR REPLACE FUNCTION m02_tenancy.create_personal_tenant(
    p_name text, p_language text, p_owner_user uuid, p_setup_token text)
RETURNS TABLE (tenant_id uuid, lifecycle_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  new_tenant uuid;
  new_op uuid;
  by_name text;
BEGIN
  IF oaf.current_credential_kind() IS NOT NULL THEN
    RAISE EXCEPTION 'create_personal_tenant: a credential is presented' USING ERRCODE = '42501';
  END IF;
  IF session_user = 'oaf_auth' THEN
    by_name := 'signup';
  ELSIF p_setup_token IS NULL THEN
    RAISE EXCEPTION 'create_personal_tenant: no setup token' USING ERRCODE = '42501';
  ELSIF oaf.check_setup_token(p_setup_token) THEN
    by_name := 'setup';
  ELSE
    RAISE EXCEPTION 'create_personal_tenant: the setup token is not valid' USING ERRCODE = '42501';
  END IF;
  IF p_owner_user IS NULL OR p_name IS NULL OR p_language IS NULL THEN
    RAISE EXCEPTION 'create_personal_tenant: invalid argument' USING ERRCODE = '22023';
  END IF;
  new_tenant := gen_random_uuid();
  IF COALESCE(oaf.tenant_id_tombstoned(new_tenant), true) THEN
    RAISE EXCEPTION 'tenant.id_tombstoned' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO m02_tenancy.tenants (id, name, kind, default_language)
  VALUES (new_tenant, p_name, 'standard', p_language);
  INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (new_tenant, 'active');
  INSERT INTO oaf.lifecycle_ops (target_tenant_id, op, "by", owner_user_id, key_state)
  VALUES (new_tenant, 'create', by_name, p_owner_user,
          'pending_key')
  RETURNING id INTO new_op;
  PERFORM oaf.create_owner_membership(new_op);
  IF by_name = 'setup' THEN
    PERFORM oaf.enqueue_signup_key_job(new_op);
  END IF;
  INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
  VALUES (gen_random_uuid(), new_tenant, 'tenancy.tenant.created', by_name,
          p_owner_user::text,
          jsonb_build_object('tenant_id', new_tenant, 'kind', 'standard',
                             'parent_id', NULL, 'language', p_language));
  RETURN QUERY SELECT new_tenant, new_op;
END
$$"""

# A141 (oaf-api#131): 0011's body, reading a pending first-workspace key as setting_up.
MY_WORKSPACES = """CREATE OR REPLACE FUNCTION m02_tenancy.my_workspaces(
    p_after uuid, p_limit integer)
RETURNS TABLE (membership_id uuid, workspace_name text, role text, state text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_user uuid;
BEGIN
  IF oaf.current_credential_kind() IS DISTINCT FROM 'session' THEN
    RAISE EXCEPTION 'auth.credential_kind_not_accepted' USING ERRCODE = 'P0001';
  END IF;
  IF p_limit IS NOT NULL AND (p_limit < 1 OR p_limit > 100) THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  caller_user := oaf.current_subject();
  IF caller_user IS NULL THEN
    RETURN;
  END IF;
  RETURN QUERY
    SELECT m.id, t.name, m.role,
           CASE
             WHEN t.state = 'active' AND EXISTS (
               SELECT 1 FROM oaf.lifecycle_ops o
                WHERE o.target_tenant_id = t.id AND o.op = 'create'
                  AND o."by" IN ('signup', 'setup') AND o.key_state = 'pending_key'
             ) THEN 'setting_up'
             ELSE t.state
           END
      FROM oaf.memberships m
      JOIN m02_tenancy.tenants t ON t.id = m.tenant_id
     WHERE m.user_id = caller_user
       AND (p_after IS NULL OR m.id > p_after)
       AND (t.state <> 'deleted' OR t.purge_after > now())
     ORDER BY m.id
     LIMIT COALESCE(p_limit, 50);
END
$$"""

# A63 (R21, R39, T16, C61): 0018's body, enqueuing a fresh key job for a first workspace too.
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
              WHERE o.target_tenant_id = caller AND o.op = 'create'
                AND o."by" IN ('signup', 'setup') AND o.key_state = 'pending_key') THEN
    PERFORM oaf.enqueue_signup_key_job(new_op);
    key_job := true;
  END IF;
  RETURN QUERY
    SELECT t.id, t.name, t.kind, t.state, t.is_publisher, t.parent_id IS NOT NULL, t.purge_after,
           key_job
      FROM m02_tenancy.tenants t WHERE t.id = caller;
END
$$"""

# The momentary grant (oaf-api#21): oaf_owner acts as the owner for the three replacements.
STATEMENTS = (
    "GRANT oaf_tenancy TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_tenancy",
    "SET ROLE oaf_tenancy",
    CREATE_PERSONAL,
    MY_WORKSPACES,
    RESTORE_CURRENT,
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_tenancy",
    "REVOKE oaf_tenancy FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
