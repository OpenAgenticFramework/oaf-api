# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``EXECUTE`` on A169 ``oaf.enqueue_firing_job_row`` for M11's definer owner (oaf-api#421).

A169 (``0025``) is executable by M11's definer owner alone, the owner of
``oaf.enqueue_due_schedules()`` and ``oaf.enqueue_watcher_polls()``, which call it with the tenant,
trigger, key and secret read from M11's own rows. That role is a phase 2 role and this chain's
definers are phase 1, so its grant is a revision of its own after the one that creates the
function, as ``0024``'s grant of ``oaf.current_tenant()`` to the same role was. The role already
enters this schema (M1's revision 0026). The grant is made as the function's owner, under the
momentary grant (oaf-api#21).
"""

from alembic import op

from oaf_api.db.guard.manifest import M11_DEFINER, MINTING

revision = "0026_firing_job_row_grant"
down_revision = "0025_firing_jobs"
branch_labels = None
depends_on = None

GRANTS = (
    f"GRANT {MINTING} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"SET ROLE {MINTING}",
    "GRANT EXECUTE ON FUNCTION oaf.enqueue_firing_job_row(uuid, text, uuid, text, uuid) "
    f"TO {M11_DEFINER}",
    "RESET ROLE",
    f"REVOKE {MINTING} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
