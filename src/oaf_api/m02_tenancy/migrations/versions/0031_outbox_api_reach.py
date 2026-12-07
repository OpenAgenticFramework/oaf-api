# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M2's event definers out of a tenant session's reach (oaf-api#460).

A76 (``read_outbox``) and A77 (``enqueue_event_job``) are definers owned by roles that bypass the
tenant wall, and neither filters by tenant: A76 returns every tenant's event ids and types, and A77
finds any tenant's event by id and queues a job in that event's tenant (and says, by refusing or
not, whether an event exists). Both were granted to the API login, so a tenant's API session could
read other tenants' events and queue work from them.

**A77 is the event worker's alone.** No API code path calls it: the enqueuers in ``src`` run on the
worker's connection (``events/worker.py``, ``WORKER_ROLE``). ``EXECUTE`` is taken from ``oaf_app``.

**A76 moves to the admission cache's own login.** The API process's admission cache
(``m02_tenancy/outbox.py``, for M1's admission cache) polls this reader with no credential, across
every tenant: an event about any tenant may change what that tenant's next request is admitted as. A
check in the body on the session's tenant settings would be no boundary, since the API login can
clear them. So ``EXECUTE`` goes to ``oaf_admission``, a login only the cache's engine uses, with
``USAGE`` on this schema, and is taken from ``oaf_app``. Bootstrap creates the login and its
password file before any migration runs. The event worker keeps its grant; the body, owner and
result are unchanged.

Every grant and revoke on a definer is made by its owner, the grantor, under the momentary grant
(oaf-api#21). Forward only.
"""

from alembic import op

from oaf_api.db.guard.manifest import ADMISSION

revision = "0031_outbox_api_reach"
down_revision = "0030_triggers_lifecycle_grant"
branch_labels = None
depends_on = None

SCHEMA = "m02_tenancy"
READER = f"{SCHEMA}_outbox_reader"
READ_SIGNATURE = f"{SCHEMA}.read_outbox(bigint, integer)"
EVENT_JOBS = f"{SCHEMA}_event_jobs"
ENQUEUE_SIGNATURE = f"{SCHEMA}.enqueue_event_job(uuid, text)"

STATEMENTS = (
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {ADMISSION}",
    f"GRANT {READER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"SET ROLE {READER}",
    f"GRANT EXECUTE ON FUNCTION {READ_SIGNATURE} TO {ADMISSION}",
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
