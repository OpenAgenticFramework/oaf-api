# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Secret assignments, release 2 (M05 *Amendments (2026-11-29, OpenAgenticFramework#671)* items 2, 7
and 9; slice 1c).

* **Release 1's check goes.** ``CHECK (NOT assignment_required)`` kept every row unrestricted while
  an older API process might still serve; every process of release 1 enforces assignments, so from
  here a connection of kind ``http_api_key`` or ``http_bearer`` is created restricted
  (``PostgresConnections.create``). No existing row changes: each keeps ``false``.
* **Assigning and removing are a signed-in person's** (item 7, owner decision 5): the application
  login gains ``INSERT`` and ``DELETE`` on ``connection_assignments``, and the wall that let a key
  and a run do everything they may do is split in three, so the database says what item 2 says:

  - ``tenant_wall`` (``FOR ALL``): the tenant's **sessions** only. A session inserts and deletes
    rows. The login's ``UPDATE`` is the two first-use columns, so that is all a session could
    update as well; no session code path writes them (``record_first_use`` takes a run only).
  - ``tenant_read`` (``FOR SELECT``): release 1's wall, unchanged -- a session, a key and a run of
    the tenant read; a delegation, a job and a file link read nothing.
  - ``run_first_use`` (``FOR UPDATE``): the tenant's **runs** only, in both directions. With the
    column grant that is "a run sets the two first-use columns and nothing else"
    (``record_first_use``).

  So a key or a run that tried to insert is refused by the wall, and its delete finds no row.
* **Section 4 gains** ``tools.connection.assigned`` and ``tools.connection.unassigned`` (item 8):
  ``0021``'s outbox list, and those two.

No foreign key leaves the schema, and none is added (rules 4). Rollback is a restore (ADR 0010
point 9): the backup it restores predates this revision, so it holds no restricted row.
"""

from alembic import op

revision = "0025_assignment_writes"
down_revision = "0024_imap_smtp_brokered"
branch_labels = None
depends_on = None

SCHEMA = "m05_tools"
TABLE = f"{SCHEMA}.connection_assignments"

TENANT = "tenant_id = (SELECT oaf.current_tenant())"
SESSION_ONLY = f"{TENANT} AND (SELECT oaf.current_credential_kind()) = 'session'"
RUN_ONLY = f"{TENANT} AND (SELECT oaf.current_credential_kind()) = 'run'"
# Release 1's wall (``0023_connection_assignments``), now the read policy.
NO_DELEGATION_NO_JOB_NO_LINK = (
    f"{TENANT} "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation' "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'job' "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
)

#: ``0021_api_catalogue``'s list, written out so this revision is fixed, and item 8's two.
EVENT_TYPES = (
    "tools.connection.created",
    "tools.connection.updated",
    "tools.connection.deleted",
    "tools.connection.tested",
    "tools.connection.needs_attention",
    "tools.tool_version.registered",
    "tools.package.installed",
    "tools.mcp_server.imported",
    "tools.openapi_import.imported",
    "tools.api_catalogue.entry_updated",
    "tools.connection.assigned",
    "tools.connection.unassigned",
)

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.outbox DROP CONSTRAINT outbox_type_check, "
    "ADD CONSTRAINT outbox_type_check CHECK (type IN ("
    + ", ".join(f"'{t}'" for t in EVENT_TYPES)
    + "))",
    f"ALTER TABLE {SCHEMA}.connections "
    "DROP CONSTRAINT connections_no_assignment_required_in_release_1",
    f"DROP POLICY tenant_wall ON {TABLE}",
    f"CREATE POLICY tenant_wall ON {TABLE} USING ({SESSION_ONLY}) WITH CHECK ({SESSION_ONLY})",
    f"CREATE POLICY tenant_read ON {TABLE} FOR SELECT USING ({NO_DELEGATION_NO_JOB_NO_LINK})",
    f"CREATE POLICY run_first_use ON {TABLE} FOR UPDATE USING ({RUN_ONLY}) WITH CHECK ({RUN_ONLY})",
)

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (f"GRANT INSERT, DELETE ON {TABLE} TO oaf_app",)


def upgrade() -> None:
    for statement in (*STATEMENTS, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
