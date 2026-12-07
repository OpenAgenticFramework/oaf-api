# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What ``oaf_setup_writer`` needs of the authority schema (oaf-api#242).

``oaf_setup_writer`` owns A131 ``oaf.create_first_admin_rows`` and A132 ``oaf.reset_operator_rows``,
the two row writers behind ``createFirstAdmin`` and ``recoverOperatorAccess`` (M1's
``0019_first_admin_rows``). A definer runs its body as its owner, so the owner is
what needs every read and write those two bodies make.

Two reads are this chain's, and A131 makes both in **one** statement:

* ``oaf.memberships`` -- the owner membership of the first admin's first workspace, which M2's
  tenant creation wrote through A3 earlier in the same transaction. A131 answers
  ``FirstAdmin.membership_id`` with it, and no caller can name one: the ``WHERE`` reads the
  membership of the user A131 is creating and of no other.
* ``oaf.lifecycle_ops`` -- the bound on that read, and the reason the pair is not a lookup by user
  alone. A131 admits the membership only if the tenant it names carries a ``create`` row of
  **this transaction** (``txid = pg_current_xact_id()``), by ``setup``, whose ``owner_user_id`` is
  the user A131 was handed. So the function cannot be pointed at a workspace that already existed,
  and the user id it is given cannot be used to attach the first admin to anybody else's tenant.

**Why these two grants are here and not in M1's chain.** Both tables are this chain's, and a module
migration may not grant on a schema it does not own. Each ``EXECUTE`` goes in the chain that
creates its function: A11 ``oaf.revoke_all_sessions`` in M1's (``0019_first_admin_rows``), and A32
and A135 in M17's (``0003_setup_token_purpose``) -- the rule ``oaf/0009_egress_writer_grants`` and
``oaf/0014_reset_link_grants`` state: a pin's ``executable_by`` is compared exactly at every
module's pass of the guard, so a grant made from another chain fails that chain's pass on the way.
The schema's ``USAGE`` goes with the reads, because a privilege inside a schema a role cannot enter
is dead letter (oaf-api#186).

**This widens no role's reach.** ``oaf_setup_writer`` is ``NOLOGIN``, so nothing can connect as it;
neither table carries row-level security, so the owner stays ``NOBYPASSRLS``; and the grants are by
column, which is what keeps A131 off every other column of two authority tables -- in particular
``oaf.memberships`` is read and never written here (the membership is A3's), and no privilege on
``oaf.credentials`` is granted at all. A132 revokes sessions through A11, whose own body is the
single place that statement lives.
"""

from alembic import op

from oaf_api.db.guard.manifest import SETUP_WRITER

revision = "0017_setup_writer_grants"
down_revision = "0016_worker_subject_grants"
branch_labels = None
depends_on = None

# At module level, as every migration here keeps its statements: the guard's attribution test reads
# the SQL constants of the module, and a statement built inside ``upgrade`` is one it cannot see.
GRANTS = (
    f"GRANT USAGE ON SCHEMA oaf TO {SETUP_WRITER}",
    f"GRANT SELECT (id, user_id, tenant_id, role) ON oaf.memberships TO {SETUP_WRITER}",
    'GRANT SELECT (target_tenant_id, op, "by", owner_user_id, txid) '
    f"ON oaf.lifecycle_ops TO {SETUP_WRITER}",
)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
