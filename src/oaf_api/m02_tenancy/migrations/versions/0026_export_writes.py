# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The owner's export writes its own job row (oaf-api#31, Phase 2 Task 1d).

``m02_tenancy.exports`` has granted the API login ``SELECT`` only since 0001, so nothing could
create an export. Contract M02 section 1 lists the table as RLS-walled with the API reading it and
says nothing about who writes it; the ``tenants`` rule ("every insert and every lifecycle change
goes through a ``oaf_tenancy`` definer") is about the lifecycle of a tenant, which reaches other
tenants' rows. An export never does: it is one row of the caller's own tenant, under the wall that
already confines every read of it. So the smallest safe grant is a plain one under that wall rather
than a ``BYPASSRLS`` definer that would have to restore the confinement by hand.

The wall (0024) is ``tenant_id = oaf.current_tenant()``, no delegation, no ``file_link``, in both
``USING`` and ``WITH CHECK``, so an insert or an update naming another tenant is refused by the
database whatever the application does. The grants are column grants: the insert writes the key
and who asked; the update moves the state and its three companions, which the table's own checks
keep consistent (a ``done`` export has a file and a finish time, a ``failed`` one an error).

**One export in progress per workspace** (contract M02 section 3, ``tenant.export_in_progress``) is
a partial unique index, so two owners pressing the button at once cannot both start one: the
second insert fails on the index whichever transaction commits first.
"""

from alembic import op

revision = "0026_export_writes"
down_revision = "0025_files_maintenance_login"
branch_labels = None
depends_on = None

SCHEMA = "m02_tenancy"

INDEXES = (
    f"CREATE UNIQUE INDEX exports_one_in_progress ON {SCHEMA}.exports (tenant_id) "
    "WHERE state IN ('queued', 'running')",
)

# At module level, so the guard's attribution test can read them; see oaf/0008.
GRANTS = (
    f"GRANT INSERT (tenant_id, id, requested_by) ON {SCHEMA}.exports TO oaf_app",
    f"GRANT UPDATE (state, file_id, finished_at, error) ON {SCHEMA}.exports TO oaf_app",
)


def upgrade() -> None:
    for statement in (*INDEXES, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
