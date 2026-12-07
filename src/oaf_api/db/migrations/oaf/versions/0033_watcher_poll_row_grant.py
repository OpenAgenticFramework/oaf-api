# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A169's new signature is granted to M11's definer owner (oaf-api#566).

``0032`` dropped the five-argument A169 and created the six-argument one, and a ``DROP`` takes the
function's grants with it. This grants it again — **in its own revision, as ``0026`` did for
``0025``, and for the same reason**: M11's definer owner is a phase 2 role and the ``oaf`` chain's
definers are pinned phase 1, so a grant to it is recorded as ``granted_later`` and
``granted_later`` must name a revision **after** the one that creates the function
(``tests/db/test_manifest.py::test_every_later_grant_is_a_later_revision_of_the_same_chain`` and
``…::test_every_pinned_role_is_in_the_roster_by_the_pins_phase`` hold both halves of that, and CI
is what caught me putting the grant in ``0032`` itself).

Between ``0032`` and this revision the function exists and M11's definer owner cannot call it, so no
watcher poll is enqueued. That window is one upgrade long and is the same one ``0025``/``0026``
have.

The grant is made as the function's owner, under the momentary grant (oaf-api#21).
"""

from alembic import op

from oaf_api.db.guard.manifest import M11_DEFINER, MINTING

revision = "0033_watcher_poll_row_grant"
down_revision = "0032_watcher_poll_connection"
branch_labels = None
depends_on = None

GRANTS = (
    f"GRANT {MINTING} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"SET ROLE {MINTING}",
    "GRANT EXECUTE ON FUNCTION "
    "oaf.enqueue_firing_job_row(uuid, text, uuid, text, uuid, uuid) "
    f"TO {M11_DEFINER}",
    "RESET ROLE",
    f"REVOKE {MINTING} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
