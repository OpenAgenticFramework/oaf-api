# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Event jobs get their own dequeue and a way to finish (oaf-api#14, the module event worker).

The worker parked on 2026-11-02 for two gaps measured on ``main``, and both are closed here:

1. **Dispatch fields.** ``oaf.dequeue_job()`` returns ``(job_id, job_tenant_id, job_kind,
   credential)``; for an event job the kind is the constant ``'event'`` and the consumer and event
   are not returned, while ``oaf_worker`` holds no grant on ``oaf.jobs`` to read them. So event jobs
   get their own dequeue, ``oaf.dequeue_event_job(text)``, which returns the job's consumer and
   event id beside the credential, and ``oaf.dequeue_job()`` stops taking them -- the same split
   ruling T15 made for ``create_tenant_key`` jobs, which only M3's own dequeue takes.
2. **Completion and retry.** Nothing wrote ``state = 'done'`` and nothing returned a taken job to
   the queue. ``oaf.finish_event_job(uuid, boolean)`` does both: done on success, and on failure
   back to ``queued`` with a back-off in the new ``not_before`` column, or ``cancelled`` once the
   job has been tried ten times.

**Only the job's own credential finishes it.** The dequeue records the credential it minted on the
job row (``credential_id``), and the finish is refused unless the transaction's scope is that
credential, live, in the job's tenant. ``oaf_worker`` is also the login of the orchestrator, the
runner and the trigger service, so a finish keyed on the job id alone would let any of them mark
any event job done and drop the mail it stands for. A dequeue after the lease has run out mints a
new credential and replaces ``credential_id``, so a stalled first attempt can no longer finish the
job either: two holders never both believe they own it.

**The credential's subject is the job.** M1's resolver names a ``job`` credential's actor from its
subject (``job_<id>``) and falls back to the credential id. With the job as subject the actor is
the same on every attempt, which is what lets a retry replay an internal call's idempotency key
rather than be refused as another actor's (ADR 0020 amendment 7).

**The consumer argument is not a tenant.** It is one of the fixed set A92 enqueues for, so a worker
takes only the jobs it has handlers for: the event worker serves ``m13`` in phase 1, and a job
queued for a consumer nobody runs yet stays queued rather than failing ten times.

**A lease that runs out is taken again, under the same rules as a failure.** The lease is the
credential's lifetime, 15 minutes. A worker that dies or hangs holding a job leaves it ``taken``
with a lease in the past; the dequeue takes it again once the failure back-off has also passed
since the lease lapsed, and cancels it instead (raising a warning) once it has had ten attempts.
Without that, a handler that hangs or kills its process would never reach the finish that counts
attempts, and the job would be handed out on every lapsed lease for ever.

All three definers are owned by ``oaf_minting``, which owns every definer that creates a bearer
row; it gains ``UPDATE`` on the three new or newly written columns and nothing else. ``CREATE OR
REPLACE`` keeps ``oaf.dequeue_job()``'s owner, grants and configuration; only its owner may replace
it, so the baseline's momentary grant is used, as ``0003`` did.
"""

from alembic import op

from oaf_api.db.guard.manifest import MINTING, WORKER

revision = "0020_event_job_completion"
down_revision = "0019_broker_token_minting"
branch_labels = None
depends_on = None

DEQUEUE_EVENT = "oaf.dequeue_event_job(text)"
FINISH_EVENT = "oaf.finish_event_job(uuid, boolean)"

TABLE = (
    "ALTER TABLE oaf.jobs ADD COLUMN not_before timestamptz",
    "ALTER TABLE oaf.jobs ADD COLUMN credential_id uuid",
    "CREATE INDEX jobs_event_due_idx ON oaf.jobs (consumer, created_at, id) "
    "WHERE kind = 'event' AND state IN ('queued', 'taken')",
    f"GRANT UPDATE (not_before, lease_until, credential_id) ON oaf.jobs TO {MINTING}",
)

DEFINERS = (
    # Takes one queued job and mints a job credential in the job's own tenant, valid 15 minutes.
    # Sign-up key jobs are taken only through M3's own dequeue (Ruling (2026-10-29) T15), and event
    # jobs only through oaf.dequeue_event_job (oaf-api#14).
    """CREATE OR REPLACE FUNCTION oaf.dequeue_job()
RETURNS TABLE (job_id uuid, job_tenant_id uuid, job_kind text, credential text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  taken record;
  bearer text;
BEGIN
  SELECT q.id, q.tenant_id, q.kind INTO taken
    FROM oaf.jobs q
   WHERE q.state = 'queued' AND q.kind <> 'create_tenant_key' AND q.kind <> 'event'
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
$$""",
    # One event job of one consumer, due or with its lease run out, and a job credential in the
    # job's own tenant whose subject is the job; the lease is the credential's 15 minutes.
    """CREATE FUNCTION oaf.dequeue_event_job(p_consumer text)
RETURNS TABLE (job_id uuid, job_tenant_id uuid, consumer text, event_id uuid, attempts integer,
               credential text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  taken record;
  bearer text;
  minted uuid;
  lapsed integer;
BEGIN
  IF p_consumer IS NULL OR p_consumer NOT IN ('m06', 'm08', 'm13', 'm14', 'm15') THEN
    RAISE EXCEPTION 'dequeue_event_job: invalid argument' USING ERRCODE = '22023';
  END IF;
  -- A job whose holder never finished it (hung or crashed) counts its attempts here too: past the
  -- tenth, a lapsed lease cancels it rather than handing it out again.
  UPDATE oaf.jobs q SET state = 'cancelled', lease_until = NULL
   WHERE q.kind = 'event' AND q.consumer = p_consumer AND q.state = 'taken'
     AND q.lease_until < now() AND q.attempts >= 10;
  GET DIAGNOSTICS lapsed = ROW_COUNT;
  IF lapsed > 0 THEN
    RAISE WARNING 'dequeue_event_job: % event job(s) cancelled after their last attempt lapsed',
      lapsed;
  END IF;
  -- A lapsed lease is retaken only after the same back-off a failed finish would have set.
  SELECT q.id, q.tenant_id, q.consumer, q.event_id, q.attempts INTO taken
    FROM oaf.jobs q
   WHERE q.kind = 'event' AND q.consumer = p_consumer
     AND ((q.state = 'queued' AND (q.not_before IS NULL OR q.not_before <= now()))
          OR (q.state = 'taken'
              AND q.lease_until + LEAST(interval '5 seconds' * power(2, q.attempts - 1),
                                        interval '1 hour') <= now()))
   ORDER BY q.created_at, q.id
   LIMIT 1
   FOR UPDATE SKIP LOCKED;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  bearer := 'oafj_ten_' || replace(taken.tenant_id::text, '-', '') || '_'
            || replace(gen_random_uuid()::text, '-', '')
            || replace(gen_random_uuid()::text, '-', '');
  BEGIN
    INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at)
    VALUES (encode(sha256(convert_to(bearer, 'UTF8')), 'hex'), taken.tenant_id, 'job', taken.id,
            now() + interval '15 minutes')
    RETURNING credential_id INTO minted;
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'dequeue_event_job: that credential already exists' USING ERRCODE = '23505';
  END;
  UPDATE oaf.jobs
     SET state = 'taken', taken_at = now(), attempts = oaf.jobs.attempts + 1,
         lease_until = now() + interval '15 minutes', not_before = NULL, credential_id = minted
   WHERE id = taken.id;
  job_id := taken.id;
  job_tenant_id := taken.tenant_id;
  consumer := taken.consumer;
  event_id := taken.event_id;
  attempts := taken.attempts + 1;
  credential := bearer;
  RETURN NEXT;
END
$$""",
    # The job this transaction's credential was minted for: done, or back to the queue after a
    # back-off of 5 s doubling to at most an hour, or cancelled after the tenth attempt.
    """CREATE FUNCTION oaf.finish_event_job(p_job uuid, p_ok boolean) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  job record;
  outcome text;
BEGIN
  IF p_job IS NULL OR p_ok IS NULL THEN
    RAISE EXCEPTION 'finish_event_job: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT c.credential_id INTO caller
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind = 'job';
  SELECT q.id, q.attempts INTO job
    FROM oaf.jobs q
   WHERE q.id = p_job AND q.kind = 'event' AND q.state = 'taken'
     AND caller IS NOT NULL AND q.credential_id = caller
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'finish_event_job: not a job this credential holds' USING ERRCODE = '42501';
  END IF;
  IF p_ok THEN
    outcome := 'done';
  ELSIF job.attempts >= 10 THEN
    outcome := 'cancelled';
  ELSE
    outcome := 'queued';
  END IF;
  UPDATE oaf.jobs
     SET state = outcome, lease_until = NULL,
         not_before = CASE WHEN outcome = 'queued'
                           THEN now() + LEAST(interval '5 seconds' * power(2, job.attempts - 1),
                                              interval '1 hour')
                      END
   WHERE id = job.id;
  RETURN outcome;
END
$$""",
)

STATEMENTS = (
    *TABLE,
    f"GRANT {MINTING} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {MINTING}",
    f"SET ROLE {MINTING}",
    *DEFINERS,
    f"REVOKE EXECUTE ON FUNCTION {DEQUEUE_EVENT} FROM PUBLIC",
    f"REVOKE EXECUTE ON FUNCTION {FINISH_EVENT} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {DEQUEUE_EVENT} TO {WORKER}",
    f"GRANT EXECUTE ON FUNCTION {FINISH_EVENT} TO {WORKER}",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {MINTING}",
    f"REVOKE {MINTING} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
