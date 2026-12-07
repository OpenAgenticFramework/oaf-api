# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What ``oaf_egress_writer`` needs of the authority schema: ``USAGE``, and ``EXECUTE`` on
``oaf.current_subject()`` and ``oaf.current_credential_is_operator()`` (A46) — oaf-api#191, for
oaf-runner#18.

``oaf_egress_writer`` owns A143 and A144, the egress allowlist's only write and only whole read
(M10 sections 1 and 2). Each body checks the operator credential before anything else, and A143
takes ``created_by`` from the subject rather than from its argument; a definer runs its body as its
owner, so the owner is what needs both grants.

**Made in M1's chain, for the reason ``0006_vault_owner_operator_check`` gives** and not in the
``oaf`` chain, which was the first thing tried: M1 creates A46, and the ``oaf`` chain runs before
M1, so an ``oaf`` revision granting on it fails with *function
oaf.current_credential_is_operator() does not exist*. A46's pin lists this grantee from M1's pass
onward, which is when the guard can first see it.

**The schema's ``USAGE`` and ``oaf.current_subject()``'s ``EXECUTE`` are not here**, they are in
``oaf/0009_egress_writer_grants``. A pin's ``executable_by`` is compared **exactly** at every
module's pass, with no delivery gate on the grantee set, so a grantee of a function pinned to
``oaf/0001`` has to be granted in the ``oaf`` chain or the ``oaf`` pass fails before this revision
runs. Each ``EXECUTE`` therefore goes in the chain that creates its function, and the ``USAGE``
goes with the earlier of the two, because ``EXECUTE`` in a schema a role cannot enter is dead
letter (oaf-api#186).

A46 is owned by ``oaf_operator_check``, so only that role may grant ``EXECUTE`` on it: the
momentary grant of ``0007_job_owner_operator_check``, taken back at once.

The grant widens nothing: A46 answers only whether the caller's own credential is an operator's,
and the role is ``NOLOGIN`` and ``NOBYPASSRLS``, so nothing can connect as it and it crosses no
tenant wall. It exists to own two definers and hold their grants.
"""

from alembic import op

from oaf_api.db.guard.manifest import EGRESS_WRITER, OPERATOR_CHECK

revision = "0008_egress_writer_grants"
down_revision = "0007_job_owner_operator_check"
branch_labels = None
depends_on = None


# At module level, as every migration here keeps its statements: the guard's attribution test
# imports this module and reads its SQL constants, so a statement built inside ``upgrade`` is one
# that test cannot see and cannot check the schema-usage pin against.
STATEMENTS = (
    f"GRANT {OPERATOR_CHECK} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"SET ROLE {OPERATOR_CHECK}",
    f"GRANT EXECUTE ON FUNCTION oaf.current_credential_is_operator() TO {EGRESS_WRITER}",
    "RESET ROLE",
    f"REVOKE {OPERATOR_CHECK} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
