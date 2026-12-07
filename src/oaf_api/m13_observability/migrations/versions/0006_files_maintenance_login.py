# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M13's purge for the files-maintenance login.

The login of ``oaf-files-maintenance`` (oaf-api#402; coordinator ruling on
OpenAgenticFramework/OpenAgenticFramework#71, 2026-11-16): the service stops logging in as
``oaf_maint``, whose password is stored nowhere by design, and gets its own login with exactly the
grants its code calls. Every ``EXECUTE`` goes in the chain that creates its function, granted by the
function's owner under the momentary grant (oaf-api#21), since a grantor must hold the privilege
with grant option and only the owner does. ``USAGE`` on the schema is beside it, without which an
``EXECUTE`` here is dead letter (oaf-api#186). ``oaf_maint`` keeps its own grants: it is the
operator's login and owns everything through its memberships either way.

``m13_observability.purge_tenant_rows(uuid)``, owned by ``oaf_purge``: the grace-end purge's
step for this module.
"""

from alembic import op

from oaf_api.db.guard.manifest import FILES_MAINTENANCE

revision = "0006_files_maintenance_login"
down_revision = "0005_no_file_link_walls"
branch_labels = None
depends_on = None

SCHEMA = "m13_observability"
LOGIN = FILES_MAINTENANCE

# At module level, so the guard's attribution test can read them; see oaf/0008.
GRANTS = (
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {LOGIN}",
    "GRANT oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "SET ROLE oaf_purge",
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.purge_tenant_rows(uuid) TO {LOGIN}",
    "RESET ROLE",
    "REVOKE oaf_purge FROM oaf_owner",
)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
