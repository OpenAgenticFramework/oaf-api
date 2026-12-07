# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``EXECUTE`` on ``oaf.current_credential_is_operator()`` (A46) for ``oaf_vault_job_owner``, the
owner of M3's ``pending_signup_key_count`` (A126; contract M03 section 2, *Vault reads*;
oaf-api#118). That definer admits an operator caller (class O) by asking A46, and a definer runs its
body as its owner.

Made in M1's chain, which creates A46, for the reason given in ``0006_vault_owner_operator_check``:
the guard runs after every module's upgrade and A46's pin lists this grantee from M1's pass onward.
``oaf_vault_job_owner`` cannot log in, and A46 answers only about the caller's own credential.
"""

from alembic import op

revision = "0007_job_owner_operator_check"
down_revision = "0006_vault_owner_operator_check"
branch_labels = None
depends_on = None


STATEMENTS = (
    "GRANT oaf_operator_check TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "SET ROLE oaf_operator_check",
    "GRANT EXECUTE ON FUNCTION oaf.current_credential_is_operator() TO oaf_vault_job_owner",
    "RESET ROLE",
    "REVOKE oaf_operator_check FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
