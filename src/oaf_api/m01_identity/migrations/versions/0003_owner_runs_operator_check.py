# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``EXECUTE`` on ``oaf.current_credential_is_operator()`` (A46) for ``oaf_owner``, the owner of
``oaf.write_installation_secret`` (A36), which refuses any caller but the operator or the
maintenance login (contract M03 section 1). A definer runs its body as its owner, so A36's owner
must be able to run A46. Made in M1's chain, which creates A46, so the guard after this module's
upgrade sees the grant its pin lists.
"""

from alembic import op

revision = "0003_owner_runs_operator_check"
down_revision = "0002_authority_definers"
branch_labels = None
depends_on = None


# The grant is the owner's to make: oaf_owner acts as the owner for this one statement (the
# momentary grant of oaf-api#21) and gives the membership back.
STATEMENTS = (
    "GRANT oaf_operator_check TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "SET ROLE oaf_operator_check",
    "GRANT EXECUTE ON FUNCTION oaf.current_credential_is_operator() TO oaf_owner",
    "RESET ROLE",
    "REVOKE oaf_operator_check FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
