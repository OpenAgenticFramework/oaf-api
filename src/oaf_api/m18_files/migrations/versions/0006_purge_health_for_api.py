# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``m18_files.purge_health()`` for the API's login (oaf-api#36).

Contract M18 section 2 names two callers of ``purge_health``: the files-maintenance run, which ends
every pass with it (``0005``), and **oaf-api (M13)**, whose platform health reports overdue
purges from it, with no credential (kinds none). This grants the second: ``EXECUTE`` to
``oaf_app``, which already holds ``USAGE`` on the schema (``0003``). The grant is made by the
function's owner under the momentary grant, as ``0005``'s are, since only the owner holds it with
grant option.

The definer reads the tombstones as their purge owner and returns two counts; no tenant id leaves
it, and it takes no argument a caller could aim at a tenant.
"""

from alembic import op

revision = "0006_purge_health_for_api"
down_revision = "0005_files_maintenance_login"
branch_labels = None
depends_on = None

SCHEMA = "m18_files"

# At module level, so a test can read exactly what is granted.
GRANTS = (
    "GRANT oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "SET ROLE oaf_purge",
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.purge_health() TO oaf_app",
    "RESET ROLE",
    "REVOKE oaf_purge FROM oaf_owner",
)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
