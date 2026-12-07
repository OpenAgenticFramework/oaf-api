# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``EXECUTE`` on ``oaf.current_tenant()`` and ``USAGE`` on this schema for ``oaf_vault_link``, the
owner of the vault's two file-link definers (oaf-api#28, contract list A99 and A103).

Both definers take the tenant from ``oaf.current_tenant()``, never from an argument, and the
owner is ``NOLOGIN BYPASSRLS`` with no other reach into this schema. The grant is this chain's to
make, because the function is ``0001``'s (the rule ``0016_worker_subject_grants`` sets out), so the
pin needs no ``granted_later``. ``oaf.current_file_link()`` is the identity module's function and
its grant to the same owner is in that chain; the definers themselves and their tables are created
by the vault's own chain, which runs after both.

It widens nothing else: the function answers only the caller's own scope.
"""

from alembic import op

from oaf_api.db.guard.manifest import VAULT_LINK

revision = "0021_vault_link_grants"
down_revision = "0020_event_job_completion"
branch_labels = None
depends_on = None

GRANTS = (
    f"GRANT USAGE ON SCHEMA oaf TO {VAULT_LINK}",
    f"GRANT EXECUTE ON FUNCTION oaf.current_tenant() TO {VAULT_LINK}",
)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
