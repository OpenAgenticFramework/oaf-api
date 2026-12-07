# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``USAGE`` on this module's schema for ``oaf_worker`` (oaf-api#186, second instance).

``0002_tenancy_definers`` grants ``oaf_worker`` ``EXECUTE`` on ``m02_tenancy.read_outbox`` and
``m02_tenancy.enqueue_event_job`` — the two functions the event worker drives this module's
fan-out with — and never ``USAGE`` on ``m02_tenancy``. M1, M3 and M13 all grant their schema's
``USAGE`` to ``oaf_worker`` beside the same two ``EXECUTE`` grants; this module is the only one
that does not, so the worker could not call either function.

Found by the derived guard check added with oaf-api#186 on its first run, not by hand. It is the
same fault as that ticket's — ``EXECUTE`` inside a schema the grantee cannot enter — with a
different victim: there the caller was a definer's owner role, here it is the worker's login.

**Not a loosening.** Schema ``USAGE`` only permits looking objects up; every capability still
needs its own privilege, and ``oaf_worker`` holds ``SELECT`` on nothing in this schema. With the
two ``EXECUTE`` grants it already has, this is exactly the intended capability — reading this
module's outbox through its reader definer (R38) — and nothing more.

**The revision number skips a run deliberately.** ``0003`` and ``0004`` are reserved in the guard
manifest for oaf-api#124 (``0003_deletion_definers``) and oaf-api#126
(``0004_support_grant_definers``), neither merged. Taking the next free number would collide with
a ticket that has not started, and two children of ``0002`` would leave this module's chain with
two heads. ``0010`` cannot collide with either, and whichever of those two lands next sets its
``down_revision`` to this revision, as any author does to the head they find.
"""

from alembic import op

revision = "0010_worker_schema_usage"
down_revision = "0002_tenancy_definers"
branch_labels = None
depends_on = None


# At module level, so the guard's attribution test can read it; see oaf/0008.
GRANTS = ("GRANT USAGE ON SCHEMA m02_tenancy TO oaf_worker",)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
