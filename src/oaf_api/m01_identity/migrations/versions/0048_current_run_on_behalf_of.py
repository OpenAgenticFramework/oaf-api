# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf.current_run_on_behalf_of()``: the user a run credential acts for (glue#627).

M01's source table makes the actor of a ``run`` credential with an on-behalf-of user that user
(source ``assistant``), and M13 refuses an audit entry whose actor is not the call context's
(ruling R5). A service outside this repository resolves a forwarded credential itself
(``ForwardedCall``), from ``oaf.current_subject()`` alone, so for the meta assistant's run it named
the run as the actor: M11's ``trigger.created`` entries were refused ``audit.context_mismatch``
and its triggers were recorded as created by the run. Which user a run acts for is
``RunScope.on_behalf_of_user_id``, recorded in ``m01_identity.run_scopes``, and another module may
not read this schema. So this definer answers that one fact about the credential in scope.

**No argument at all**, in the shape of ``oaf.current_run_thread()``: it reaches the credential in
scope or nothing. NULL for any credential that is not a ``run`` and for a run with no recorded scope
or no on-behalf-of user. It reads ``run_scopes`` behind that table's own tenant wall, which binds
its owner (the migrate login) too, so it answers only for the tenant whose credential is in scope.
Not in contracts list A, and said so: the pull request asks for it to be added or renamed.
"""

from alembic import op

revision = "0048_current_run_on_behalf_of"
down_revision = "0047_workflow_event_jobs"
branch_labels = None
depends_on = None

SIGNATURE = "oaf.current_run_on_behalf_of()"

STATEMENTS: tuple[str, ...] = (
    """CREATE FUNCTION oaf.current_run_on_behalf_of() RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF oaf.current_credential_kind() IS DISTINCT FROM 'run' THEN
    RETURN NULL;
  END IF;
  RETURN (SELECT r.on_behalf_of_user_id FROM m01_identity.run_scopes r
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
