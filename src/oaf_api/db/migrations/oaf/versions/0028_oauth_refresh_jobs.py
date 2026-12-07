# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf.jobs`` names the connection an OAuth refresh job is for (oaf-api#39).

Ruling R6: an OAuth refresh is a job **keyed on the connection row**. M5's
``oaf.enqueue_oauth_refresh`` (A19, one connection) and ``oaf.enqueue_due_oauth_refreshes``
(A82, every connection whose access token expires within 10 minutes) write those jobs, and
nothing in ``oaf.jobs`` could say which connection a job was for. So:

* **``connection_id``**, written only for kind ``oauth_refresh``; a ``CHECK`` ties the two together,
  so a refresh job always names its connection and no other job names one. It is a plain ``uuid``:
  no foreign key leaves the authority schema into a module's (rules 4).
* **One live refresh job per connection**: a unique index over the connection of every ``queued``
  or ``taken`` refresh job, so the due scan run twice, or a refresh-on-use beside it, queues one
  job. A finished or cancelled job leaves the index, so the next expiry queues the next refresh.

* **``oaf.dequeue_job()`` never takes one**, replaced in place by its owner (the minting role,
  which keeps owner, grants and configuration) with one change to ``0025``'s body: ``oauth_refresh``
  is left out, as firing jobs were in ``0025``. The generic dequeue would hand it out with a plain
  ``job`` credential to whichever worker asked, and none of them refreshes a token. The refresh
  worker and its own dequeue are oaf-api#43 (phase 3 Task 2a), the one consumer of the kind; until
  then no code calls A19 or A82, so no such row exists outside a test.
"""

from alembic import op

from oaf_api.db.guard.manifest import MINTING

revision = "0028_oauth_refresh_jobs"
down_revision = "0027_triggers_logins"
branch_labels = None
depends_on = None

STATEMENTS = (
    "ALTER TABLE oaf.jobs ADD COLUMN connection_id uuid",
    "ALTER TABLE oaf.jobs ADD CONSTRAINT jobs_oauth_refresh_shape CHECK "
    "((kind = 'oauth_refresh') = (connection_id IS NOT NULL))",
    "CREATE UNIQUE INDEX jobs_one_live_oauth_refresh ON oaf.jobs (connection_id) "
    "WHERE kind = 'oauth_refresh' AND state IN ('queued', 'taken')",
)

# 0025's body, less every OAuth refresh job, which only oaf-api#43's refresh worker takes.
DEQUEUE_JOB = """CREATE OR REPLACE FUNCTION oaf.dequeue_job()
RETURNS TABLE (job_id uuid, job_tenant_id uuid, job_kind text, credential text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  taken record;
  bearer text;
BEGIN
  SELECT q.id, q.tenant_id, q.kind INTO taken
    FROM oaf.jobs q
   WHERE q.state = 'queued' AND q.kind <> 'create_tenant_key' AND q.kind <> 'event'
     AND q.kind <> 'oauth_refresh' AND q.trigger_id IS NULL
   ORDER BY q.created_at, q.id
   LIMIT 1
   FOR UPDATE SKIP LOCKED;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  UPDATE oaf.jobs SET state = 'taken', taken_at = now(), attempts = attempts + 1
   WHERE id = taken.id;
  bearer := 'oafj_ten_' || replace(taken.tenant_id::text, '-', '') || '_'
            || replace(gen_random_uuid()::text, '-', '')
            || replace(gen_random_uuid()::text, '-', '');
  BEGIN
    INSERT INTO oaf.credentials (hash, tenant_id, kind, expires_at)
    VALUES (encode(sha256(convert_to(bearer, 'UTF8')), 'hex'), taken.tenant_id, 'job',
            now() + interval '15 minutes');
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'dequeue_job: that credential already exists' USING ERRCODE = '23505';
  END;
  job_id := taken.id;
  job_tenant_id := taken.tenant_id;
  job_kind := taken.kind;
  credential := bearer;
  RETURN NEXT;
END
$$"""

REPLACEMENT = (
    f"GRANT {MINTING} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {MINTING}",
    f"SET ROLE {MINTING}",
    DEQUEUE_JOB,
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {MINTING}",
    f"REVOKE {MINTING} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*STATEMENTS, *REPLACEMENT):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
