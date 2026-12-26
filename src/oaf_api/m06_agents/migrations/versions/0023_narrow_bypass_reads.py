# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6: the roles that bypass the tenant wall read the columns their bodies name (oaf-api#146).

``oaf_purge`` held ``SELECT`` on the whole of every table it empties. Its bodies run
``DELETE ... WHERE tenant_id = ...``, which needs ``SELECT`` on the columns of the condition and
nothing else, so that is what it keeps.

The module's outbox reader reads the outbox by column as well (oaf-api#145).

``release_test_snapshot_references`` is owned by ``oaf_purge`` too. It finds the snapshot by
``id``, asks whether a result of it is still open and deletes the references it made, so those
three tables keep the columns it names.

Only grants change: no body, no table and no row. ``REVOKE SELECT`` on a table takes any column
grant with it, so each narrow grant follows its revoke, in the migration's one transaction.

Forward only, as every revision is (ADR 0010 point 9).
"""

from alembic import op

revision = "0023_narrow_bypass_reads"
down_revision = "0022_trigger_move_pending"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"

# Built, not written: see 0001's module docstring.
READER = SCHEMA + "_outbox_reader"

# Tables ``oaf_purge`` deletes from by tenant alone.
BY_TENANT = (
    "agent_tests",
    "agent_versions",
    "agents",
    "edit_locks",
    "host_grants",
    "knowledge_chunks",
    "knowledge_set_sources",
    "knowledge_sets",
    "knowledge_sources",
    "notes",
    "outbox",
    "thread_messages",
    "threads",
)

# (role, table, the columns it may read)
READS: tuple[tuple[str, str, str], ...] = (
    *(("oaf_purge", table, "tenant_id") for table in BY_TENANT),
    ("oaf_purge", "agent_test_snapshots", "tenant_id, id"),
    ("oaf_purge", "agent_test_results", "tenant_id, snapshot_id, passed"),
    ("oaf_purge", "version_references", "tenant_id, referrer_kind, referrer_id"),
    (READER, "outbox", "seq, id, type, xact"),
)


def upgrade() -> None:
    for role, table, columns in READS:
        op.execute(f"REVOKE SELECT ON {SCHEMA}.{table} FROM {role}")
        op.execute(f"GRANT SELECT ({columns}) ON {SCHEMA}.{table} TO {role}")


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
