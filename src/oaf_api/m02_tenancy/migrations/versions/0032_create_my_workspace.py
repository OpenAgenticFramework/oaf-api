# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A signed-in person creates a workspace of their own (``createMyWorkspace``).

Until now a workspace was made only by sign-up (A56 in ``oaf-auth``) or by the first admin, so a
person already signed in could join more workspaces by invitation and never start one.
``m02_tenancy.create_my_workspace(text, text)`` is that path:

* **Session only, and the person is the subject.** It refuses 42501 for any credential that is not
  a session and for a session with no subject. The owner is ``oaf.current_subject()``; nothing in
  the call names a user or a tenant.
* **The installation's setting decides.** It asks M1's ``oaf.may_create_workspace()`` from inside
  its body and raises ``auth.operator_required`` when the answer is no: the setting keeps
  creation to the operator, which is what that code's message says. So the route's own check is
  not the only one.
* **Written as a sign-up's workspace is**: the tenant, its ``oaf.tenant_links`` row, a ``create``
  lifecycle row by ``signup`` with the person as ``owner_user_id`` and key state ``pending_key``,
  the owner membership (A3) and the durable ``create_tenant_key`` job (A106), all in this
  transaction. ``by = 'signup'`` names "a person's own workspace", made at sign-up or later by that
  person; the outbox event's ``actor_kind`` (``session`` here, ``signup`` from ``oaf-auth``) tells
  the two apart. Reusing it means the key worker, ``my_workspaces``' ``setting_up`` state, restore
  and ``login_memberships`` already handle the new workspace, with no definer of theirs changed.
* It answers the tenant, the lifecycle row and the new owner membership.

Owned by ``oaf_tenancy`` as A56 is, executable by ``oaf_app`` alone.
"""

from alembic import op

revision = "0032_create_my_workspace"
down_revision = "0031_outbox_api_reach"
branch_labels = None
depends_on = None

SCHEMA = "m02_tenancy"
SIGNATURE = "m02_tenancy.create_my_workspace(text, text)"

CREATE_MY_WORKSPACE = """CREATE FUNCTION m02_tenancy.create_my_workspace(
    p_name text, p_language text)
RETURNS TABLE (tenant_id uuid, lifecycle_id uuid, membership_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_user uuid;
  new_tenant uuid;
  new_op uuid;
  new_membership uuid;
BEGIN
  IF oaf.current_credential_kind() IS DISTINCT FROM 'session' THEN
    RAISE EXCEPTION 'create_my_workspace: a session is required' USING ERRCODE = '42501';
  END IF;
  caller_user := oaf.current_subject();
  IF caller_user IS NULL THEN
    RAISE EXCEPTION 'create_my_workspace: no subject' USING ERRCODE = '42501';
  END IF;
  IF p_name IS NULL OR btrim(p_name) = '' OR length(p_name) > 200
     OR p_language IS NULL OR p_language NOT IN ('en', 'es') THEN
    RAISE EXCEPTION 'create_my_workspace: invalid argument' USING ERRCODE = '22023';
  END IF;
  IF NOT COALESCE(oaf.may_create_workspace(), false) THEN
    RAISE EXCEPTION 'auth.operator_required' USING ERRCODE = 'P0001';
  END IF;
  new_tenant := gen_random_uuid();
  IF COALESCE(oaf.tenant_id_tombstoned(new_tenant), true) THEN
    RAISE EXCEPTION 'tenant.id_tombstoned' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO m02_tenancy.tenants (id, name, kind, default_language)
  VALUES (new_tenant, p_name, 'standard', p_language);
  INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (new_tenant, 'active');
  INSERT INTO oaf.lifecycle_ops (target_tenant_id, op, "by", owner_user_id, key_state)
  VALUES (new_tenant, 'create', 'signup', caller_user, 'pending_key')
  RETURNING id INTO new_op;
  new_membership := oaf.create_owner_membership(new_op);
  PERFORM oaf.enqueue_signup_key_job(new_op);
  INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
  VALUES (gen_random_uuid(), new_tenant, 'tenancy.tenant.created', 'session',
          caller_user::text,
          jsonb_build_object('tenant_id', new_tenant, 'kind', 'standard',
                             'parent_id', NULL, 'language', p_language));
  RETURN QUERY SELECT new_tenant, new_op, new_membership;
END
$$"""

# The momentary grant (oaf-api#21): oaf_owner acts as the owner while it creates the definer.
STATEMENTS = (
    "GRANT oaf_tenancy TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_tenancy",
    "SET ROLE oaf_tenancy",
    CREATE_MY_WORKSPACE,
    f"REVOKE EXECUTE ON FUNCTION {SIGNATURE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO oaf_app",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_tenancy",
    "REVOKE oaf_tenancy FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
