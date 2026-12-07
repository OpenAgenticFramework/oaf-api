# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Secret assignments, release 1 (M05 *Amendments (2026-11-29, OpenAgenticFramework#671)* items 1, 2
and 9; slice 1b).

* **``connections.assignment_required``**, ``NOT NULL DEFAULT false``, with
  ``CHECK (NOT assignment_required)``. Release 1 enforces assignments and has no operation that
  writes one, so the schema itself keeps every connection unrestricted: an older API process, which
  ignores the table, can never meet a restricted row while it still serves. Release 2 drops the
  check in the same release that registers the writes (item 9). Every existing row takes the
  default, so an upgrade restricts nothing.
* **``connection_assignments``**: one row per (connection, agent or workflow) that may use a
  restricted connection. The key is ``(tenant_id, connection_id, target_kind, target_id)``; ``id``
  is new at every insert (``gen_random_uuid``), so a pair removed and assigned again is a second
  instance, and ``record_first_use`` confirms the instance it was handed. A foreign key to
  ``connections`` inside the schema, carrying ``tenant_id``, with delete cascade: a deleted
  connection's assignments go with it, the purge's included.
* **The wall** (ADR 0014): ``ENABLE`` and ``FORCE`` with the one policy ``tenant_wall`` every M05
  table but ``connections``, ``oauth_apps`` and ``outbox`` has: no ``delegation``, no ``job``, no
  ``file_link``. A ``job`` never polls a restricted kind (item 1), so nothing of it reads here.
* **What the application login gains**: ``SELECT``, and ``UPDATE`` of the two first-use columns
  only, which is all a run writes (``record_first_use``). No ``INSERT`` or ``DELETE``: release 1
  serves no write, and release 2's writes arrive with their own grants.

No foreign key leaves the schema (rules 4): ``target_id`` names an M6 agent or an M8 workflow and is
plain text, and ``first_used_run`` is the run's id, plain text too.
"""

from alembic import op

revision = "0023_connection_assignments"
down_revision = "0022_http_bearer_secret_kind"
branch_labels = None
depends_on = None

SCHEMA = "m05_tools"

NO_DELEGATION_NO_JOB_NO_LINK = (
    "tenant_id = (SELECT oaf.current_tenant()) "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation' "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'job' "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
)

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.connections "
    "ADD COLUMN assignment_required boolean NOT NULL DEFAULT false, "
    # Release 1 (item 9): no row is restricted until release 2 drops this.
    "ADD CONSTRAINT connections_no_assignment_required_in_release_1 "
    "CHECK (NOT assignment_required)",
    f"""
    CREATE TABLE {SCHEMA}.connection_assignments (
        id uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
        tenant_id uuid NOT NULL,
        connection_id uuid NOT NULL,
        target_kind text NOT NULL CHECK (target_kind IN ('agent', 'workflow')),
        target_id text NOT NULL CHECK (length(target_id) BETWEEN 1 AND 80),
        assigned_by text NOT NULL CHECK (length(assigned_by) BETWEEN 1 AND 80),
        assigned_at timestamptz NOT NULL DEFAULT now(),
        first_used_run text CHECK (length(first_used_run) BETWEEN 1 AND 80),
        first_used_at timestamptz,
        CHECK ((first_used_run IS NULL) = (first_used_at IS NULL)),
        PRIMARY KEY (tenant_id, connection_id, target_kind, target_id),
        FOREIGN KEY (tenant_id, connection_id) REFERENCES {SCHEMA}.connections (tenant_id, id)
            ON DELETE CASCADE
    )
    """,
    f"CREATE INDEX connection_assignments_by_target ON {SCHEMA}.connection_assignments "
    "(tenant_id, target_kind, target_id)",
    f"ALTER TABLE {SCHEMA}.connection_assignments ENABLE ROW LEVEL SECURITY",
    f"ALTER TABLE {SCHEMA}.connection_assignments FORCE ROW LEVEL SECURITY",
    f"CREATE POLICY tenant_wall ON {SCHEMA}.connection_assignments "
    f"USING ({NO_DELEGATION_NO_JOB_NO_LINK}) WITH CHECK ({NO_DELEGATION_NO_JOB_NO_LINK})",
)

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    f"GRANT SELECT ON {SCHEMA}.connection_assignments TO oaf_app",
    f"GRANT UPDATE (first_used_run, first_used_at) ON {SCHEMA}.connection_assignments TO oaf_app",
)


def upgrade() -> None:
    for statement in (*STATEMENTS, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
