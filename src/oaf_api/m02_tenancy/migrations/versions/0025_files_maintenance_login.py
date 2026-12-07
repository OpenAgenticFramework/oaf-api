# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A25, A26 and the held-by-buyers count for the files-maintenance login.

The login of ``oaf-files-maintenance`` (oaf-api#402; coordinator ruling on
OpenAgenticFramework/OpenAgenticFramework#71, 2026-11-16): the service stops logging in as
``oaf_maint``, whose password is stored nowhere by design, and gets its own login with exactly the
grants its code calls. Every ``EXECUTE`` goes in the chain that creates its function, granted by the
function's owner under the momentary grant (oaf-api#21), since a grantor must hold the privilege
with grant option and only the owner does. ``USAGE`` on the schema is beside it, without which an
``EXECUTE`` here is dead letter (oaf-api#186). ``oaf_maint`` keeps its own grants: it is the
operator's login and owns everything through its memberships either way.

A25 ``oaf.claim_grace_end_purge()``, A26 ``oaf.complete_grace_end_purge(uuid)`` and
``oaf.count_purges_held_by_buyers()``, all owned by ``oaf_purge``: the grace-end purge's claim,
its last step, and the hold it reports (oaf-api#219). They live in the authority schema, so the
``USAGE`` is on ``oaf``; this module has no ``purge_tenant_rows`` of its own (A26 is M2's).
"""

from alembic import op

from oaf_api.db.guard.manifest import FILES_MAINTENANCE

revision = "0025_files_maintenance_login"
down_revision = "0024_no_file_link_walls"
branch_labels = None
depends_on = None

SCHEMA = "m02_tenancy"
LOGIN = FILES_MAINTENANCE

# At module level, so the guard's attribution test can read them; see oaf/0008.
GRANTS = (
    f"GRANT USAGE ON SCHEMA oaf TO {LOGIN}",
    "GRANT oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "SET ROLE oaf_purge",
    f"GRANT EXECUTE ON FUNCTION oaf.claim_grace_end_purge() TO {LOGIN}",
    f"GRANT EXECUTE ON FUNCTION oaf.complete_grace_end_purge(uuid) TO {LOGIN}",
    f"GRANT EXECUTE ON FUNCTION oaf.count_purges_held_by_buyers() TO {LOGIN}",
    "RESET ROLE",
    "REVOKE oaf_purge FROM oaf_owner",
)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
