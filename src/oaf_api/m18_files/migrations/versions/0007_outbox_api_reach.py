# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M18's event reader is the event worker's alone (oaf-api#460).

A76 (``read_outbox``) and A77 (``enqueue_event_job``) are definers owned by roles that bypass the
tenant wall, and neither filters by tenant: A76 returns every tenant's event ids and types, and A77
finds any tenant's event by id and queues a job in that event's tenant (and says, by refusing or
not, whether an event exists). Both were granted to the API login, so a tenant's API session could
read other tenants' events and queue work from them. Their one intended caller is the event worker
(``oaf_worker``), which reads across tenants by design (rulings R33, R38). This module has no
A77 yet, so only its A76 changes here; the guard pins its A77 to the worker alone for when it
comes.

**A76: ``EXECUTE`` is taken from ``oaf_app``**, so only the event worker's login holds it. No API
code path calls it: the readers and enqueuers in ``src`` run on the worker's connection
(``events/worker.py``, ``WORKER_ROLE``). Revoked by the owner, as the grantor, under the momentary
grant (oaf-api#21). Forward only: the definer keeps its body, owner and the worker's grant.
"""

from alembic import op

revision = "0007_outbox_api_reach"
down_revision = "0006_purge_health_for_api"
branch_labels = None
depends_on = None

SCHEMA = "m18_files"
READER = f"{SCHEMA}_outbox_reader"
READ_SIGNATURE = f"{SCHEMA}.read_outbox(bigint, integer)"

STATEMENTS = (
    f"GRANT {READER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"SET ROLE {READER}",
    f"REVOKE EXECUTE ON FUNCTION {READ_SIGNATURE} FROM oaf_app",
    "RESET ROLE",
    f"REVOKE {READER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
