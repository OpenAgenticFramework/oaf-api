# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The first workspace's tenant key is deferred, as a signed-up tenant's is (oaf-api#242).

Coordinator ruling on oaf-api#277 (2026-11-05), option A. The installation's master key is setup
**step 3**, and step 3 needs the first admin's session, so the first workspace exists before any
master key does. M3's vault refuses every key operation until a master key is active, so the first
workspace cannot be given its key inside ``createFirstAdmin``'s transaction. It is created **after**
the master key instead, by the same durable path a sign-up uses: the ``create`` lifecycle row is
written ``pending_key``, the same transaction enqueues a ``create_tenant_key`` job (A106), and
M3's key worker stores version 1 once a master key exists (A107, A108).

This revision is the one piece of that in the ``oaf`` chain: ``oaf.lifecycle_ops``'s own CHECK,
which admitted a key state only on a row ``by = 'signup'``. It now admits it on a row
``by = 'setup'`` too, and on nothing else -- a buyer's row (``by = 'publisher'``) still carries no
key state, because a buyer's key is created in its creating transaction under the publisher's
credential. The rest is in the chains that own each function: M2's ``0019`` writes the row and
enqueues the job, M3's ``0012`` lets A106 and A107 accept a ``setup`` row, and M1's
``0019_first_admin_rows`` reads it for ``login_memberships``.

**The constraint is named here**, where it was anonymous. ``0001_roles_and_authority`` wrote both
row CHECKs of the table without names, so Postgres called them ``lifecycle_ops_check`` and
``lifecycle_ops_check1`` in the order they were written; the second is the key-state one. Naming
its replacement means the next change to it does not depend on that order again.

**No existing row can fail it.** Every row the old CHECK admitted, the new one admits: the new
condition is the old one widened by one value of ``by``.
"""

from alembic import op

revision = "0018_setup_key_pending"
down_revision = "0017_setup_writer_grants"
branch_labels = None
depends_on = None

# At module level, as every migration here keeps its statements: the guard's attribution test reads
# the SQL constants of the module, and a statement built inside ``upgrade`` is one it cannot see.
STATEMENTS = (
    "ALTER TABLE oaf.lifecycle_ops DROP CONSTRAINT lifecycle_ops_check1",
    "ALTER TABLE oaf.lifecycle_ops ADD CONSTRAINT lifecycle_ops_key_state_creator "
    "CHECK (key_state IS NULL OR (op = 'create' AND \"by\" IN ('signup', 'setup')))",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
