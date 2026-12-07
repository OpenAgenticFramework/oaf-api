# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The lifecycle state of a ``file_link``'s own workspace, for M1's admission (oaf-api#415).

M1 admits every credential by asking M2 for its tenant's state, and M2 answers from
``m02_tenancy.tenants`` behind the wall. ``0024`` made that wall refuse a ``file_link`` (contract
M18 section 1: every tenant table but M18's two is invisible to it), so a redeemed link's
admission read no row and answered ``tenant.not_found``, and every M18 download link failed in a
process wired with the real resolver (measured on oaf-api#416).

``oaf.link_tenant_state()`` answers the one value admission needs -- the state -- from
``oaf.tenant_links``, the authority copy of each ``tenants`` row that M2's definers keep in step,
for the caller's derived tenant and nothing else. It takes no argument, so it cannot be pointed at
another workspace; it admits a ``file_link`` and refuses every other kind, so it widens nothing for
a credential that can already read its own row; and it returns no name, no parent, nothing from
``tenants``, so 0024's property -- a link sees no tenant row -- still holds.

In the authority schema, beside ``oaf.current_delegation_actions()`` (``0016``), because M1 calls
it and M1's code may name no other module's schema. Owned by ``oaf_tenancy``, which owns M2's
definers and already holds ``SELECT`` on ``oaf.tenant_links`` (``0002``). One plain string
literal, because the guard reads the expected body from this file's own text.
"""

from alembic import op

revision = "0027_link_tenant_state"
down_revision = "0026_export_writes"
branch_labels = None
depends_on = None

DEFINERS: tuple[str, ...] = (
    """CREATE FUNCTION oaf.link_tenant_state()
RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  found_state text;
BEGIN
  IF oaf.current_credential_kind() IS DISTINCT FROM 'file_link' THEN
    RAISE EXCEPTION 'link_tenant_state: credential kind not admitted' USING ERRCODE = '42501';
  END IF;
  caller := oaf.current_tenant();
  IF caller IS NULL THEN
    RETURN NULL;
  END IF;
  SELECT l.state INTO found_state FROM oaf.tenant_links l WHERE l.tenant_id = caller;
  RETURN found_state;
END
$$""",
)

SIGNATURE = "oaf.link_tenant_state()"

EXECUTE_GRANTS = (
    f"REVOKE EXECUTE ON FUNCTION {SIGNATURE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO oaf_app",
)

# The momentary grant (oaf-api#21), with CREATE on oaf for the ownership change alone.
OWNERS = (
    "GRANT oaf_tenancy TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_tenancy",
    f"ALTER FUNCTION {SIGNATURE} OWNER TO oaf_tenancy",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_tenancy",
    "REVOKE oaf_tenancy FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*DEFINERS, *EXECUTE_GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
