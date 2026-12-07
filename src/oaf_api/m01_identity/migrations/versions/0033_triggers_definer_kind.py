# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``EXECUTE`` on ``oaf.current_credential_kind()`` for M11's definer owner (oaf-triggers#1).

M11's test-button definer, A14 ``oaf.enqueue_trigger_run(uuid, text)``, admits the session and API
key kinds only (contract M11 section 3, ``testTrigger``): a job, a run or a delegation is refused
before any row is read. It asks the kind of the credential in scope through this function. The
grant is in this chain because ``0026_link_and_bound_job`` is the revision that last replaced the
function (owner, grants and configuration kept), so the pin's later grants are owed here.

It widens nothing else: the function answers only the caller's own scope.
"""

from alembic import op

from oaf_api.db.guard.manifest import M11_DEFINER

revision = "0033_triggers_definer_kind"
down_revision = "0032_files_maintenance_login"
branch_labels = None
depends_on = None

GRANTS = (f"GRANT EXECUTE ON FUNCTION oaf.current_credential_kind() TO {M11_DEFINER}",)


def upgrade() -> None:
    for statement in GRANTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
