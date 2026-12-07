# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``EXECUTE`` on ``oaf.current_credential_is_operator()`` (A46) for ``oaf_vault_installation``,
the owner of M3's installation-scope definers (contract M03 section 2, *Installation-scope
writes*; oaf-api#115). Every one of those bodies admits an operator caller (class O) by asking A46,
and a definer runs its body as its owner, so the owner must be able to run A46.

Made in M1's chain, which creates A46, for the same reason as ``0003_owner_runs_operator_check``:
the guard runs after every module's upgrade, and the pin lists this grantee, so the grant has to
exist from M1's pass onward rather than appear several modules later with M3's migration.
``oaf_vault_installation`` cannot log in, and A46 answers only about the caller's own credential.
"""

from alembic import op

revision = "0006_vault_owner_operator_check"
# 0005 is the plan's name for M1's keys-and-operator migration, not yet minted; whichever of the
# two lands second moves its down_revision onto the other.
down_revision = "0004_tenant_bound_values"
branch_labels = None
depends_on = None


# The grant is the owner's to make: oaf_owner acts as the owner for this one statement (the
# momentary grant of oaf-api#21) and gives the membership back.
STATEMENTS = (
    "GRANT oaf_operator_check TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "SET ROLE oaf_operator_check",
    "GRANT EXECUTE ON FUNCTION oaf.current_credential_is_operator() TO oaf_vault_installation",
    "RESET ROLE",
    "REVOKE oaf_operator_check FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
