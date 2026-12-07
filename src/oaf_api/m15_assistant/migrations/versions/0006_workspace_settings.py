# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The workspace's assistant settings (OpenAgenticFramework#572; contract M15 section 1
``workspace_settings`` and section 3 *Acting without asking*).

* ``workspace_settings`` -- one row per tenant: ``act_without_asking`` (off by default; no row is
  off), who last changed it and when, and a revision. Changed only by an admin's session through
  ``updateAssistantSettings``; read by every member (the banner) and by the assistant's run for its
  definition (``get_assistant_definition``), never written by a run.
* Its wall is the one ``onboarding_profiles`` has: the tenant's rows, refused to a delegation, a
  ``job`` and a ``file_link``.
* ``purge_tenant_rows`` is replaced in place to empty it too, under ``SET ROLE`` to its owner as
  M6's 0007 replaced M6's, so it keeps its owner and its grants.

Grants: the API login reads, inserts and updates the row (no delete: turning it off is an update);
the purge owner reads and deletes it for the purge alone.
"""

from alembic import op

revision = "0006_workspace_settings"
down_revision = "0005_onboarding_completed_at"
branch_labels = None
depends_on = None

SCHEMA = "m15_assistant"
NO_FILE_LINK = "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
NO_JOB = "(SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'job'"
TENANT = "tenant_id = (SELECT oaf.current_tenant())"
NO_DELEGATION_NO_JOB_NO_LINK = (
    f"{TENANT} AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation' "
    f"AND {NO_JOB} AND {NO_FILE_LINK}"
)

TABLES: tuple[str, ...] = (
    f"""
    CREATE TABLE {SCHEMA}.workspace_settings (
        tenant_id uuid PRIMARY KEY,
        act_without_asking boolean NOT NULL DEFAULT false,
        -- NULL until someone changes it: the row an update inserts first is "never changed".
        changed_by text CHECK (changed_by ~ '^usr_[0-9a-f]{{32}}$'),
        changed_at timestamptz,
        revision integer NOT NULL DEFAULT 1 CHECK (revision >= 1),
        CHECK ((changed_by IS NULL) = (changed_at IS NULL)),
        -- On always names who turned it on, and when.
        CHECK (NOT act_without_asking OR changed_by IS NOT NULL)
    )
    """,
)

WALLS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.workspace_settings ENABLE ROW LEVEL SECURITY",
    f"ALTER TABLE {SCHEMA}.workspace_settings FORCE ROW LEVEL SECURITY",
    f"CREATE POLICY tenant_wall ON {SCHEMA}.workspace_settings "
    f"USING ({NO_DELEGATION_NO_JOB_NO_LINK}) WITH CHECK ({NO_DELEGATION_NO_JOB_NO_LINK})",
)

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    f"GRANT SELECT, INSERT, UPDATE ON {SCHEMA}.workspace_settings TO oaf_app",
    f"GRANT SELECT, DELETE ON {SCHEMA}.workspace_settings TO oaf_purge",
)

# The grace-end purge (ruling R16), children before their parents, now with the settings row.
PURGE = """CREATE OR REPLACE FUNCTION m15_assistant.purge_tenant_rows(p_tenant uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'purge_tenant_rows: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m15_assistant.outbox o WHERE o.tenant_id = p_tenant;
  DELETE FROM m15_assistant.changes c WHERE c.tenant_id = p_tenant;
  DELETE FROM m15_assistant.turns t WHERE t.tenant_id = p_tenant;
  DELETE FROM m15_assistant.conversations c WHERE c.tenant_id = p_tenant;
  DELETE FROM m15_assistant.onboarding_profiles p WHERE p.tenant_id = p_tenant;
  DELETE FROM m15_assistant.workspace_settings s WHERE s.tenant_id = p_tenant;
END
$$"""

REPLACEMENT: tuple[str, ...] = (
    "GRANT oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_purge",
    "SET ROLE oaf_purge",
    PURGE,
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_purge",
    "REVOKE oaf_purge FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*TABLES, *WALLS, *GRANTS, *REPLACEMENT):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
