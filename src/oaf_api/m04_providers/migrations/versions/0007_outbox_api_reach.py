# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M4's event readers are the event worker's alone (oaf-api#460).

A76 (``read_outbox``) and A77 (``enqueue_event_job``) are definers owned by roles that bypass the
tenant wall, and neither filters by tenant: A76 returns every tenant's event ids and types, and A77
finds any tenant's event by id and queues a job in that event's tenant (and says, by refusing or
not, whether an event exists). Both were granted to the API login, so a tenant's API session could
read other tenants' events and queue work from them. Their one intended caller is the event worker
(``oaf_worker``), which reads across tenants by design (rulings R33, R38).

**A76 and A77: ``EXECUTE`` is taken from ``oaf_app``**, so only the event worker's login holds it.
No API code path calls them: the readers and enqueuers in ``src`` run on the worker's connection
(``events/worker.py``, ``WORKER_ROLE``). Revoked by the owner, as the grantor, under the momentary
grant (oaf-api#21). Forward only: the definers keep their body, owner and the worker's grant.
"""

from alembic import op

revision = "0007_outbox_api_reach"
down_revision = "0006_embedding_default"
branch_labels = None
depends_on = None

SCHEMA = "m04_providers"
READER = f"{SCHEMA}_outbox_reader"
READ_SIGNATURE = f"{SCHEMA}.read_outbox(bigint, integer)"
EVENT_JOBS = f"{SCHEMA}_event_jobs"
ENQUEUE_SIGNATURE = f"{SCHEMA}.enqueue_event_job(uuid, text)"

STATEMENTS = (
    f"GRANT {READER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"SET ROLE {READER}",
    f"REVOKE EXECUTE ON FUNCTION {READ_SIGNATURE} FROM oaf_app",
    "RESET ROLE",
    f"REVOKE {READER} FROM oaf_owner",
    f"GRANT {EVENT_JOBS} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"SET ROLE {EVENT_JOBS}",
    f"REVOKE EXECUTE ON FUNCTION {ENQUEUE_SIGNATURE} FROM oaf_app",
    "RESET ROLE",
    f"REVOKE {EVENT_JOBS} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
