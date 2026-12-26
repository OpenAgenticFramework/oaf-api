# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The idempotency sweep reads a record's age and nothing else (oaf-api#145).

``oaf_internal_sweep`` bypasses the tenant wall and held ``SELECT`` on both idempotency tables,
whose ``response_json`` is the stored answer of an internal call. ``oaf.sweep_internal_idempotency``
runs ``DELETE ... WHERE created_at < cutoff``, which needs ``SELECT (created_at)`` alone.

Forward only, as every revision is (ADR 0010 point 9).
"""

from alembic import op

revision = "0034_narrow_sweep_reads"
down_revision = "0033_watcher_poll_row_grant"
branch_labels = None
depends_on = None

TABLES = ("oaf.oaf_internal_idempotency", "oaf.oaf_internal_idempotency_installation")


def upgrade() -> None:
    for table in TABLES:
        op.execute(f"REVOKE SELECT ON {table} FROM oaf_internal_sweep")
        op.execute(f"GRANT SELECT (created_at) ON {table} TO oaf_internal_sweep")


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
