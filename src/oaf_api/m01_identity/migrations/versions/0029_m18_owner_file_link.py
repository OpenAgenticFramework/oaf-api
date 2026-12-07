# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``EXECUTE`` on ``oaf.current_file_link()`` and ``oaf.current_credential_kind()`` for M18's
table-owner role, and on the first for the worker (oaf-api#29).

That role owns ``oaf.complete_link_upload`` (A102), which reads the link, file and method from
the first function and the kind from the second, never from its caller. It is ``NOBYPASSRLS``:
M18's walls on ``files`` and ``outbox`` call both too and are evaluated as that role on every row
A102 touches. ``0026_link_and_bound_job`` created the first and replaced the second, so both
grants are this chain's to make, as ``0027`` made the vault's; the pins name this revision as the
later grant. The role's ``USAGE`` on the authority schema is the ``oaf`` chain's
``0022_m18_link_grants``, which runs before this one.

``oaf_worker`` too: it reads M18's two job tables (README C5), whose walls call this function, and
Postgres does not promise to skip a call in a policy whose other arm already decided the row. The
function answers only the credential in scope, which under the worker is a job, so it returns no
row there.

After ``0028_service_identity_overlap`` (oaf-api#381), which landed first.
"""

from alembic import op

from oaf_api.db.guard.manifest import M18_OWNER

revision = "0029_m18_owner_file_link"
down_revision = "0028_service_identity_overlap"
branch_labels = None
depends_on = None

GRANTS = (
    f"GRANT EXECUTE ON FUNCTION oaf.current_file_link() TO {M18_OWNER}, oaf_worker",
    # A102's body asks the kind, and the walls ask it as A102's owner. This chain's grant because
    # 0026 replaced the function and its pin names that revision.
    f"GRANT EXECUTE ON FUNCTION oaf.current_credential_kind() TO {M18_OWNER}",
)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
