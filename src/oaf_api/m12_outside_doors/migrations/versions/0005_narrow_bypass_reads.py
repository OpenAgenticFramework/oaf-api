# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M12: the roles that bypass the tenant wall read the columns their bodies name (oaf-api#146).

``oaf_purge`` held ``SELECT`` on the whole of every table it empties. Its bodies run
``DELETE ... WHERE tenant_id = ...``, which needs ``SELECT`` on the columns of the condition and
nothing else, so that is what it keeps.

Only grants change: no body, no table and no row. ``REVOKE SELECT`` on a table takes any column
grant with it, so each narrow grant follows its revoke, in the migration's one transaction.

Forward only, as every revision is (ADR 0010 point 9).
"""

from alembic import op

revision = "0005_narrow_bypass_reads"
down_revision = "0004_expression_preview_scopes"
branch_labels = None
depends_on = None

SCHEMA = "m12_outside_doors"

# Tables ``oaf_purge`` deletes from by tenant alone.
BY_TENANT = ("rate_limit_counters",)

# (role, table, the columns it may read)
READS: tuple[tuple[str, str, str], ...] = (
    *(("oaf_purge", table, "tenant_id") for table in BY_TENANT),
)


def upgrade() -> None:
    for role, table, columns in READS:
        op.execute(f"REVOKE SELECT ON {SCHEMA}.{table} FROM {role}")
        op.execute(f"GRANT SELECT ({columns}) ON {SCHEMA}.{table} TO {role}")


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
