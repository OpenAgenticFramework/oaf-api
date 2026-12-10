# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Release generations gain the ``collecting`` mark (contract M05 *Amendments (2026-12-10,
OpenAgenticFramework#35)* point 1, ruling U6-12).

``oaf-admin collect-generations`` marks each candidate under the release lock before it asks M06,
M08 and M09 whether anything names it. A marked generation is refused as a migration target and as
anything a write would store, and can never become current (the ``CHECK``). The mark is cleared
for every generation that turns out to be in use, and for all of them when a collection stops.

Written by the owner roles only (the migrate login's ``oaf-release-record``, and ``oaf_maint``,
which inherits the owner): ``oaf_app`` keeps SELECT alone, which now covers the column.
"""

from alembic import op

revision = "0027_generation_collecting"
down_revision = "0026_release_generations"
branch_labels = None
depends_on = None

SCHEMA = "m05_tools"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.installation_release_generations "
    "ADD COLUMN collecting boolean NOT NULL DEFAULT false",
    f"ALTER TABLE {SCHEMA}.installation_release_generations "
    "ADD CONSTRAINT installation_release_generations_current_not_collecting "
    "CHECK (NOT (is_current AND collecting))",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
