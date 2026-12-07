# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``EXECUTE`` on A98's ``oaf.current_file_link()`` for ``oaf_vault_link`` (oaf-api#28).

The vault's two file-link definers, A99 and A103, read the link's file and method from it and
never from the caller (contract list A98: "executable by ``oaf_app`` and by ... A99's owner").
The function is created by ``0026_link_and_bound_job``, so its grant is this chain's to make;
the pin names this revision as the later grant. The owner's ``USAGE`` on the authority schema is
the ``oaf`` chain's ``0021_vault_link_grants``, which runs before this chain.
"""

from alembic import op

from oaf_api.db.guard.manifest import VAULT_LINK

revision = "0027_vault_link_file_link"
down_revision = "0026_link_and_bound_job"
branch_labels = None
depends_on = None

GRANTS = (f"GRANT EXECUTE ON FUNCTION oaf.current_file_link() TO {VAULT_LINK}",)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
