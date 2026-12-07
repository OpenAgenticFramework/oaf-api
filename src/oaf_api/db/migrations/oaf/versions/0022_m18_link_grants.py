# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What the file-link definers' two owners need of this schema (oaf-api#29).

* M18's table-owner role, the owner of ``oaf.complete_link_upload`` (A102): ``USAGE`` here, and
  ``EXECUTE`` on ``oaf.current_tenant()``. It is ``NOBYPASSRLS``, so M18's walls, which call it,
  are evaluated as this role on every row it reads or writes. Its ``EXECUTE`` on
  ``oaf.current_credential_kind()`` is M1's chain's to grant, because M1's ``0026`` replaced that
  function and its pin names that revision.
* M13's link-audit owner (A104): ``EXECUTE`` on ``oaf.current_tenant()``, from which its entry
  takes the tenant (list A104). It already enters this schema (M1's ``0026``).

Both are grants on this chain's own functions, so they are made here (the rule
``0016_worker_subject_grants`` sets out). M1's ``oaf.current_file_link()``, which A102 and the
walls also call, is that chain's grant to make too. Neither function answers anything beyond the
caller's own scope, so neither grant widens a reach.
"""

from alembic import op

from oaf_api.db.guard.manifest import LINK_AUDIT, M18_OWNER

revision = "0022_m18_link_grants"
down_revision = "0021_vault_link_grants"
branch_labels = None
depends_on = None

GRANTS = (
    f"GRANT USAGE ON SCHEMA oaf TO {M18_OWNER}",
    f"GRANT EXECUTE ON FUNCTION oaf.current_tenant() TO {M18_OWNER}, {LINK_AUDIT}",
)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
