# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``tenant_id`` of M6's tables for the files-maintenance login's row check.

The login of ``oaf-files-maintenance`` (oaf-api#402; coordinator ruling on
OpenAgenticFramework/OpenAgenticFramework#71, 2026-11-16): the service stops logging in as
``oaf_maint``, whose password is stored nowhere by design, and gets its own login with exactly the
grants its code calls. Every ``EXECUTE`` goes in the chain that creates its function, granted by the
function's owner under the momentary grant (oaf-api#21), since a grantor must hold the privilege
with grant option and only the owner does. ``USAGE`` on the schema is beside it, without which an
``EXECUTE`` here is dead letter (oaf-api#186). ``oaf_maint`` keeps its own grants: it is the
operator's login and owns everything through its memberships either way.

This module has tenant tables and no ``purge_tenant_rows`` until phase 3. The grace-end purge
passes over such a module only when it holds no row of the tenant, and fails closed when it cannot
look (the grace-end purge's ``_holds_rows``, oaf-api#368). So the login reads ``tenant_id`` of each
table, and nothing else of it: it bypasses the wall (a credential-less read under it would see no
row and strand the tenant's), so a table-level ``SELECT`` would read every tenant's rows. The guard
refuses any grant wider than these columns (``COLUMN_BOUNDED_ROLES``).
"""

from alembic import op

from oaf_api.db.guard.manifest import FILES_MAINTENANCE

revision = "0004_files_maintenance_login"
down_revision = "0003_no_file_link_walls"
branch_labels = None
depends_on = None

SCHEMA = "m06_agents"
LOGIN = FILES_MAINTENANCE

# At module level, so the guard's attribution test can read them; see oaf/0008.
GRANTS = (
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {LOGIN}",
    f"GRANT SELECT (tenant_id) ON {SCHEMA}.agents TO {LOGIN}",
    f"GRANT SELECT (tenant_id) ON {SCHEMA}.agent_versions TO {LOGIN}",
    f"GRANT SELECT (tenant_id) ON {SCHEMA}.edit_locks TO {LOGIN}",
    f"GRANT SELECT (tenant_id) ON {SCHEMA}.threads TO {LOGIN}",
    f"GRANT SELECT (tenant_id) ON {SCHEMA}.thread_messages TO {LOGIN}",
)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
