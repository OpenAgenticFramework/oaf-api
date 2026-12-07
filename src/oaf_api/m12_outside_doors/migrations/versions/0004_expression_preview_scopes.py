# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M12's rate-limit counters admit the expression preview's two scopes (oaf-api#59).

M8's ``previewExpression`` is limited to 60 per minute per user and 600 per minute per tenant
(contract M08 section 3, P4S-2), through this module's limiter (``PreviewRateLimiter``). Its counts
live in ``rate_limit_counters`` beside the request limit's, under their own scopes, so they share
the table's wall, its database-clock windows and its sweep, and every replica shares the count.
Only the ``scope`` check changes; the table, its wall and its grants are unchanged.
"""

from alembic import op

revision = "0004_expression_preview_scopes"
down_revision = "0003_files_maintenance_login"
branch_labels = None
depends_on = None

SCHEMA = "m12_outside_doors"
SCOPES = ("api_key", "tenant", "expression_preview_user", "expression_preview_tenant")

STATEMENTS = (
    f"ALTER TABLE {SCHEMA}.rate_limit_counters DROP CONSTRAINT rate_limit_counters_scope_check",
    f"ALTER TABLE {SCHEMA}.rate_limit_counters ADD CONSTRAINT rate_limit_counters_scope_check "
    "CHECK (scope IN (" + ", ".join(f"'{s}'" for s in SCOPES) + "))",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
