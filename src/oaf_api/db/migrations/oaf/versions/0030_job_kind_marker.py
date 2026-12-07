# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A plain job's credential names its job's kind (oaf-api#65).

``oaf.dequeue_job()`` hands out every job no dedicated dequeue takes -- M18's ``file_sweep`` among
them -- with a plain ``job`` credential that said nothing about which job it was for. M18's files
wall (M18's revision ``0009_phase4``) gives whole-tenant file access to the sweep job alone, so the
credential has to say it is the sweep's, in a way no caller can write.

**Replaced in place by its owner** (the minting role, which keeps owner, grants and
configuration) with one change to ``0028``'s body: the credential row it inserts carries
``bound_scope`` ``{"job_kind": <the job row's kind>}``. ``bound_source_kind`` stays ``NULL``, so
the credential is still a plain job for M1's ``authorize`` (step 1 reads the scope only of a bound
job) and for every other reader; ``oaf.current_job_binding()`` answers the scope, which is how the
wall reads it. The kind is copied from the job row the definer took, never from a caller. An event
job, a sign-up key job, a firing and an OAuth refresh are minted by their own dequeues and carry
no such marker.
"""

from alembic import op

from oaf_api.db.guard.manifest import MINTING

revision = "0030_job_kind_marker"
down_revision = "0029_oauth_refresh_dequeue"
branch_labels = None
depends_on = None

# 0028's body; the credential row carries the job's kind in bound_scope.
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
    INSERT INTO oaf.credentials (hash, tenant_id, kind, expires_at, bound_scope)
    VALUES (encode(sha256(convert_to(bearer, 'UTF8')), 'hex'), taken.tenant_id, 'job',
            now() + interval '15 minutes', jsonb_build_object('job_kind', taken.kind));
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
    for statement in REPLACEMENT:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
