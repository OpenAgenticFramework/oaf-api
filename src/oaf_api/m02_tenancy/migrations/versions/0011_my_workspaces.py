# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A141 ``m02_tenancy.my_workspaces(p_after uuid, p_limit integer)``: the caller's own memberships,
for ``listMyMemberships`` (M02 section 2, M01 section 3; ruled 2026-11-03, oaf-api#131).

A user's memberships sit in other tenants, behind walls the caller's credential cannot see, so the
read is a definer owned by ``oaf_tenancy`` (``NOLOGIN BYPASSRLS``, ruling R21), like the rest of
M2's cross-tenant reads.

**Whose memberships.** ``session`` only: any other kind is refused with
``auth.credential_kind_not_accepted``. The user is ``oaf.current_subject()`` and never an argument;
the two arguments only page, so no request can list somebody else's memberships.

**What a row says, and what it never says.** The membership id, the workspace's name, the role and
the state -- **never the tenant id** (README tenant-naming rule). ``state`` is ``setting_up`` while
the tenant is ``active`` and its sign-up ``create`` lifecycle row still has
``key_state = 'pending_key'``; otherwise the tenant's own state. A deleted workspace is listed only
while ``purge_after > now()``, so an owner is offered a restore exactly while one is possible.

**Paging.** Ordered by membership id; the cursor is the last membership id, a NULL ``p_after``
starts from the beginning. ``p_limit`` is 1 to 100 and NULL means 50; anything else is
``request.validation``.

**What its owner gains.** ``SELECT (id, user_id, tenant_id, role)`` on ``oaf.memberships``, the
one table this body reads that ``oaf_tenancy`` could not already. It already reads
``m02_tenancy.tenants`` and ``oaf.lifecycle_ops`` (``0002_tenancy_definers``) and holds ``EXECUTE``
on ``oaf.current_credential_kind()`` and, from ``oaf/0010_profile_grants``, on
``oaf.current_subject()``.

The definer is one plain string literal, not an f-string, because the guard reads its expected body
out of this file's text.
"""

from alembic import op

from oaf_api.db.guard.manifest import TENANCY

SCHEMA = "m02_tenancy"
SIGNATURE = "m02_tenancy.my_workspaces(uuid, integer)"

revision = "0011_my_workspaces"
down_revision = "0010_worker_schema_usage"
branch_labels = None
depends_on = None

DEFINER = """CREATE FUNCTION m02_tenancy.my_workspaces(p_after uuid, p_limit integer)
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
                WHERE o.target_tenant_id = t.id AND o.op = 'create' AND o."by" = 'signup'
                  AND o.key_state = 'pending_key'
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

GRANTS = (
    f"REVOKE EXECUTE ON FUNCTION {SIGNATURE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO oaf_app",
    f"GRANT SELECT (id, user_id, tenant_id, role) ON oaf.memberships TO {TENANCY}",
)

# The momentary grant (oaf-api#21), as 0002_tenancy_definers takes it.
OWNERS = (
    f"GRANT {TENANCY} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {TENANCY}",
    f"ALTER FUNCTION {SIGNATURE} OWNER TO {TENANCY}",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {TENANCY}",
    f"REVOKE {TENANCY} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (DEFINER, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
