# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``m02_tenancy.operator_workspace_directory(uuid, integer, text, uuid[])``: every workspace with
its member count and its owners, for the operator's ``listWorkspaceDirectory`` (M02 section 3).

``listWorkspacesForOperator`` (A66) answers lifecycle only. The installation's owner asked for a
view of who is in each workspace as well, so this read adds two things and nothing else: how many
members a workspace has and which users own it. It reads **no workspace data**: no agent, run,
connection, secret or file, only ``tenants`` and the membership rows of the authority schema.

**Who may read it.** The installation operator's own session: the body refuses any other kind, and
any session whose subject is not the operator, with 42501, as A66 does. The route asks
``require_operator`` first, which is what demands a recent second factor.

**Why a definer, and why this owner.** ``tenants`` is behind the tenant wall, so a list of every
workspace is a read across tenants. ``oaf_tenancy`` (``NOLOGIN BYPASSRLS``, ruling R21) owns M2's
other cross-tenant reads, A66 and A141 among them, and already holds ``SELECT`` on ``tenants`` and
``SELECT (id, user_id, tenant_id, role)`` on ``oaf.memberships`` (``0002``, ``0011``), so this
migration grants it nothing new.

**What a row says.** Id, name, kind, state, created time, member count and the owners' user ids,
ordered. The owners' names and emails are M1's to answer; the route joins the two.

**Paging and search.** Ordered by tenant id, after ``p_after``. ``p_limit`` is clamped to 1..201.
``p_search`` matches a substring of the name, case-insensitive; ``p_ids`` narrows to those
workspaces, which is how the user list reads workspace names.

The definer is one plain string literal, not an f-string, because the guard reads its expected body
out of this file's text.
"""

from alembic import op

from oaf_api.db.guard.manifest import TENANCY

SCHEMA = "m02_tenancy"
SIGNATURE = "m02_tenancy.operator_workspace_directory(uuid, integer, text, uuid[])"

revision = "0033_operator_ws_directory"
down_revision = "0032_create_my_workspace"
branch_labels = None
depends_on = None

DEFINER = """CREATE FUNCTION m02_tenancy.operator_workspace_directory(p_after uuid,
                                                         p_limit integer, p_search text,
                                                         p_ids uuid[])
RETURNS TABLE (id uuid, name text, kind text, state text, created_at timestamptz,
               member_count integer, owner_ids uuid[])
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  needle text := lower(NULLIF(btrim(p_search), ''));
BEGIN
  IF oaf.current_credential_kind() IS DISTINCT FROM 'session'
     OR NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'operator_workspace_directory: an operator session is required'
      USING ERRCODE = '42501';
  END IF;
  RETURN QUERY
    SELECT t.id, t.name, t.kind, t.state, t.created_at,
           (SELECT count(*)::integer FROM oaf.memberships m WHERE m.tenant_id = t.id),
           COALESCE((SELECT array_agg(m.user_id ORDER BY m.user_id) FROM oaf.memberships m
                      WHERE m.tenant_id = t.id AND m.role = 'owner'), '{}'::uuid[])
      FROM m02_tenancy.tenants t
     WHERE (p_after IS NULL OR t.id > p_after)
       AND (p_ids IS NULL OR t.id = ANY (p_ids))
       AND (needle IS NULL OR strpos(lower(t.name), needle) > 0)
     ORDER BY t.id
     LIMIT LEAST(GREATEST(COALESCE(p_limit, 50), 1), 201);
END
$$"""

GRANTS = (
    f"REVOKE EXECUTE ON FUNCTION {SIGNATURE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO oaf_app",
)

# The momentary grant (oaf-api#21), as 0011_my_workspaces takes it.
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
