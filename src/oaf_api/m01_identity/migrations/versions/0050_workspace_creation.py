# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Who may create a workspace once signed in: the installation's workspace-creation setting.

A signed-in person can create a workspace of their own (``createMyWorkspace``, M2). Whether they
may is the operator's call, kept beside the sign-up policy and written the same way:

* ``installation_auth_settings.workspace_creation``: ``anyone`` (the default: every signed-in
  person may create a workspace) or ``operator`` (only the installation operator may).
* ``oaf.write_workspace_creation(text)``: the operator's write, owned by
  ``oaf_auth_settings_writer`` as A133 is, executable by ``oaf_app``, refusing 42501 unless the
  credential in scope is the operator's and 22023 for a NULL or unknown mode. It writes that one
  column.
* ``oaf.may_create_workspace()``: the predicate M2's ``create_my_workspace`` asks from inside its
  body, so M2 never reads this module's table. True when the setting is ``anyone``, or when the
  credential in scope is the operator's. Same owner; ``oaf_app`` may ask it too, so
  ``getCurrentUser`` can say whether to offer the action.

``oaf_auth_settings_writer`` gains ``SELECT`` and ``UPDATE`` on the new column, nothing more.
"""

from alembic import op

SCHEMA = "m01_identity"
WRITER = "oaf_auth_settings_writer"
WRITE = "oaf.write_workspace_creation(text)"
MAY = "oaf.may_create_workspace()"

revision = "0050_workspace_creation"
down_revision = "0049_invitation_code"
branch_labels = None
depends_on = None

TABLES = (
    f"""ALTER TABLE {SCHEMA}.installation_auth_settings
        ADD COLUMN workspace_creation text NOT NULL DEFAULT 'anyone'
            CHECK (workspace_creation IN ('anyone', 'operator'))""",
    f"GRANT SELECT (workspace_creation), UPDATE (workspace_creation) "
    f"ON {SCHEMA}.installation_auth_settings TO {WRITER}",
)

WRITE_DEFINER = """CREATE FUNCTION oaf.write_workspace_creation(p_mode text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF NOT oaf.current_credential_is_operator() THEN
    RAISE EXCEPTION 'write_workspace_creation: operator only' USING ERRCODE = '42501';
  END IF;
  IF p_mode IS NULL OR p_mode NOT IN ('anyone', 'operator') THEN
    RAISE EXCEPTION 'write_workspace_creation: invalid argument' USING ERRCODE = '22023';
  END IF;
  UPDATE m01_identity.installation_auth_settings SET workspace_creation = p_mode WHERE id;
END
$$"""

MAY_DEFINER = """CREATE FUNCTION oaf.may_create_workspace() RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  mode text;
BEGIN
  SELECT s.workspace_creation INTO mode FROM m01_identity.installation_auth_settings s WHERE s.id;
  IF mode = 'anyone' THEN
    RETURN true;
  END IF;
  RETURN COALESCE(oaf.current_credential_is_operator(), false);
END
$$"""

# Hand both definers to their owner: the baseline's momentary grant, taken back at once.
OWNERS = (
    f"GRANT {WRITER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {WRITER}",
    f"SET ROLE {WRITER}",
    WRITE_DEFINER,
    MAY_DEFINER,
    f"REVOKE EXECUTE ON FUNCTION {WRITE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {WRITE} TO oaf_app",
    f"REVOKE EXECUTE ON FUNCTION {MAY} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {MAY} TO oaf_app, oaf_tenancy",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {WRITER}",
    f"REVOKE {WRITER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*TABLES, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
