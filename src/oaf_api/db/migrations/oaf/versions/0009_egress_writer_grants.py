# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``USAGE`` on the authority schema for ``oaf_egress_writer``, and ``EXECUTE`` on
``oaf.current_subject()`` — oaf-api#191, for oaf-runner#18.

``oaf_egress_writer`` owns A143 and A144, the egress allowlist's only write and only whole read
(M10 sections 1 and 2); a definer runs its body as its owner, and A143 takes ``created_by`` from
the subject rather than from its argument.

**Each ``EXECUTE`` is granted in the chain that creates its function, and that rule is what decides
this split.** A pin's ``executable_by`` is compared **exactly**, at every module's pass of the
guard, with no delivery gate on the grantee set — so a grantee added to a function pinned to
``oaf/0001`` has to be granted in the ``oaf`` chain, or the ``oaf`` pass fails before the later
chain has run. ``oaf.current_subject()`` is this chain's, so its grant is here.
``oaf.current_credential_is_operator()`` (A46) is M1's — created and pinned by M1's authority
definers revision — so its grant is in M1's own ``0008_egress_writer_grants``. Putting both in
either one chain fails: in this chain A46 does not exist yet, and in M1's the ``oaf`` pass sees a
grantee the pin lists and the database does not have.

**A46's grant is repeated here, conditionally, for the upgrade path.** See ``UPGRADE_PATH``
below: on an existing database M1's chain has already run, so A46 is present at this pass and its
pin is compared exactly before M1's ``0008`` can supply the grant. A fresh install never sees
that, which is why the suite passed — see that constant for exactly what the suite does and does
not do, measured rather than assumed.

**``USAGE`` on the schema is here rather than with A46's grant**, because this is the earliest
point at which this role holds an ``EXECUTE`` inside ``oaf`` at all — and ``EXECUTE`` on a function
in a schema a role cannot enter is dead letter, the defect oaf-api#186 was filed for. The derived
EXECUTE-implies-USAGE check that ticket added is in ``main`` and would refuse this revision's own
grant without the ``USAGE`` beside it.

Neither grant widens this role's reach. ``USAGE`` only permits looking objects up; every capability
still needs its own privilege, and ``current_subject()`` answers only about the caller's own
credential. The role is ``NOLOGIN`` and ``NOBYPASSRLS``: nothing can connect as it and it crosses
no tenant wall.
"""

from alembic import op

from oaf_api.db.guard.manifest import EGRESS_WRITER, IDEMPOTENCY_SCHEMA, OPERATOR_CHECK

revision = "0009_egress_writer_grants"
down_revision = "0008_event_job_schema_usage"
branch_labels = None
depends_on = None

# At module level, as every other migration here keeps its statements: the guard's attribution
# test imports this module and reads its SQL constants, so a statement built inside ``upgrade``
# is one that test cannot see and cannot check the schema-usage pin against.
GRANTS = (
    f"GRANT USAGE ON SCHEMA {IDEMPOTENCY_SCHEMA} TO {EGRESS_WRITER}",
    f"GRANT EXECUTE ON FUNCTION {IDEMPOTENCY_SCHEMA}.current_subject() TO {EGRESS_WRITER}",
)

# A46's grant belongs to M1's chain, which creates it — and on an **existing** database that chain
# has already run, so A46 is present at *this* pass and its pin, which now lists this role, is
# compared exactly here. The grant M1's 0008 makes arrives several modules later. Without the
# statements below the guard therefore fails after this chain's upgrade on every existing
# installation, while passing on every fresh one, where A46 does not exist yet and so is not
# checked.
#
# That asymmetry is why the suite did not see it, and the precise reason is worth recording
# because the looser version of this claim is wrong. Measured on this tree: every database a
# test uses reaches head in a single ``migrate_cli`` run, or is copied from the template that
# did. Several tests then *simulate* delivery state by writing or dropping ``alembic_version``
# rows -- which changes what the guard believes without running a migration. **No test applies
# one revision's statements and then a later revision's**, which is the path this defect was
# on. oaf-api#194 settles whether that should change.
#
# Conditional because on a fresh install A46 genuinely is not there yet. The two chains then
# grant the same EXECUTE: with A46 absent here, only M1's unconditional grant supplies it;
# with A46 already present, both do, and granting the same privilege from the same grantor
# twice is a no-op. That is the ordering argument, and it is what the tests cover — a full
# re-run of this revision against an already-migrated database is not tested, so do not read
# the word idempotent here as more than that. A46 is owned by ``oaf_operator_check``, so
# the grant needs that role, through the momentary membership ``0007_job_owner_operator_check``
# established — taken back immediately, whether or not the branch ran.
A46 = f"{IDEMPOTENCY_SCHEMA}.current_credential_is_operator()"
UPGRADE_PATH = (
    f"GRANT {OPERATOR_CHECK} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"""DO $$
BEGIN
  IF to_regprocedure('{A46}') IS NOT NULL THEN
    EXECUTE 'SET LOCAL ROLE {OPERATOR_CHECK}';
    EXECUTE 'GRANT EXECUTE ON FUNCTION {A46} TO {EGRESS_WRITER}';
    EXECUTE 'RESET ROLE';
  END IF;
END $$""",
    f"REVOKE {OPERATOR_CHECK} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*GRANTS, *UPGRADE_PATH):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
