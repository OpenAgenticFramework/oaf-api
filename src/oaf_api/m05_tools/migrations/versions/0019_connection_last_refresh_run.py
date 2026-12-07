# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``last_refresh_run``: one on-use OAuth refresh per connection per run (oaf-api#554).

M05 *Amendments (2026-11-20, oaf-runner#5)* point 2: after a 401 on an ``oauth`` route, the broker
asks ``request_token_refresh`` for one refresh of the connection, and the provider is asked **once
per connection per run**. The bound is M05's, on the row, because a count in the broker process
resets when the run gets a new box or the broker restarts. So:

* **``connections.last_refresh_run``**: the run that last asked for an on-use refresh of this
  connection. A plain ``uuid`` with no foreign key (no edge leaves the module's schema, rules 4).
  The API login may write it: ``request_token_refresh`` records the asking run under the row lock
  and commits before the provider is asked.
* **``EXECUTE`` on ``oaf.enqueue_oauth_refresh(uuid)`` (A19) for the API login.** The on-use
  refresh is the scheduled one (ruling R6): A19 queues the connection's one live refresh job, and
  the refresh worker runs it under that job's bound credential. The internal listener that serves
  ``request_token_refresh`` runs as the API login, as the refresh loop does; until now only the
  worker login held A19. No new definer (point 6).
"""

from alembic import op

from oaf_api.db.guard.manifest import M05_REFRESH

revision = "0019_connection_last_refresh_run"
down_revision = "0018_openapi_imports"
branch_labels = None
depends_on = None

SCHEMA = "m05_tools"

STATEMENTS: tuple[str, ...] = (
    f"ALTER TABLE {SCHEMA}.connections ADD COLUMN last_refresh_run uuid",
)

# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (f"GRANT UPDATE (last_refresh_run) ON {SCHEMA}.connections TO oaf_app",)

# A19's EXECUTE for the API login, granted by its owner under the momentary grant (oaf-api#21),
# taken back at once, as ``0013`` granted A82.
OWNERS: tuple[str, ...] = (
    f"GRANT {M05_REFRESH} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"SET ROLE {M05_REFRESH}",
    "GRANT EXECUTE ON FUNCTION oaf.enqueue_oauth_refresh(uuid) TO oaf_app",
    "RESET ROLE",
    f"REVOKE {M05_REFRESH} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*STATEMENTS, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
