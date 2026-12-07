# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf.current_run_thread()``: the thread a run credential's recorded scope names (oaf-api#50).

M6's memory lets a run read its own thread's earlier turns. Which thread is its own is
``RunScope.thread_id`` (ruling R13), recorded in ``m01_identity.run_scopes`` by M9 at start, and
another module's policy may not read this schema. So this definer answers that one fact about the
credential in scope, and M6's thread-message walls compare against it: a run reads and
writes only the turns of the thread its own scope names, in the database and not only in the
service.

**No argument at all**, in the shape of ``oaf.revoke_current_run_credential``: it reaches the
credential in scope or nothing. It answers NULL for any credential that is not a ``run``, for a run
with no recorded scope, and for a scope that names no thread, so a policy comparing a thread to it
admits nothing then. It reads ``run_scopes`` behind that table's own tenant wall, which binds its
owner (the migrate login) too, so it answers only for the tenant whose credential is in scope.
Not in contracts list A, and said so: the pull request asks for it to be added or renamed.
"""

from alembic import op

revision = "0042_current_run_thread"
down_revision = "0041_outbox_api_reach"
branch_labels = None
depends_on = None

SIGNATURE = "oaf.current_run_thread()"

STATEMENTS: tuple[str, ...] = (
    """CREATE FUNCTION oaf.current_run_thread() RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF oaf.current_credential_kind() IS DISTINCT FROM 'run' THEN
    RETURN NULL;
  END IF;
  RETURN (SELECT r.thread_id FROM m01_identity.run_scopes r
           WHERE r.tenant_id = oaf.current_tenant()
             AND r.run_id = oaf.current_subject());
END
$$""",
    f"REVOKE EXECUTE ON FUNCTION {SIGNATURE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO oaf_app",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
