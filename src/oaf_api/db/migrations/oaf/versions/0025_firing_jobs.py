# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Firing jobs carry their binding: A169, and the dequeue that mints a bound ``job`` (oaf-api#421).

Every triggered start runs under a ``job`` credential bound to its firing, and M1's
``record_run_scope`` and M9's ``start_triggered_run`` accept no other kind of ``job`` (M01
*Amendments (2026-11-17, oaf-api#420)*). Until this revision only a webhook firing had one; a
schedule firing could only have taken a plain ``job`` from ``oaf.dequeue_job()``, which both refuse.

* **``oaf.jobs`` gains ``trigger_id``, ``firing_key`` and ``secret_id``**, written only by A169.
  A ``CHECK`` ties them to the kind: a schedule, email or test firing has a trigger and a firing key
  and no secret; a watcher poll has a trigger, no key and at most one secret; every other job has
  none of the three. A unique index on (tenant, trigger, kind, firing key) is what makes a
  schedule slot idempotent: the same slot enqueued twice is one job.
* **A169 ``oaf.enqueue_firing_job_row(uuid, text, uuid, text, uuid)``** inserts one such row. It is
  executable by M11's definer owner alone (granted by ``0026``: a phase 2 role's grant on this
  chain's phase 1 definers is a later revision's, as 0024's was), which calls it from its own
  enqueue definers with the tenant, trigger, key and secret read from its own rows, in the shape
  of A92: M1 reads no M11 table. Kinds ``schedule_firing``, ``watcher_poll``, ``email_firing``
  and ``test_firing``; any other is refused (22023), as is a key on a watcher poll, a missing key
  on any other kind, and a secret on anything but a watcher poll.
* **``oaf.dequeue_firing_job(text)``** takes one firing job of one kind and mints its ``job``
  credential **bound to that row**: ``bound_source_kind`` the job's kind, ``bound_source_id`` the
  job id, ``bound_scope`` ``{trigger_id, firing_key}`` (``{trigger_id}`` plus ``secret_id`` when
  set, for a watcher poll). The subject is the job, so the actor is the same on every attempt. It
  answers the trigger, the key and the secret beside the credential, so the worker needs no read
  of ``oaf.jobs`` to know what it was handed. A lapsed lease is taken again after the back-off, and
  the earlier credential of that job is revoked first: one job never holds two live credentials.
* **Only the trigger worker's login takes or finishes one** (``session_user = 'oaf_worker'``,
  the login M01 names as M11's handler role for its firing definers): ``oaf_worker`` is shared by
  four services and no trigger-only login exists yet, so the body refuses every other login,
  including a role ``SET`` by the owner or the cluster administrator. A firing job of a tenant
  that is no longer ``active`` is cancelled by the dequeue, never handed out.
* **``oaf.finish_firing_job(uuid, boolean)``**: done, back to the queue with a back-off, or
  cancelled after the tenth attempt, keyed on the job row and refused unless the transaction's
  credential is the one the dequeue minted for it. It revokes that credential in the same
  transaction, so a finished firing's credential cannot start anything after.
* **``oaf.dequeue_job()`` no longer takes a firing job**, which it would hand out with a plain
  credential that nothing downstream accepts and nothing would finish.

**Why firing jobs have their own dequeue** (ruling, recorded in the pull request). M01's amendment
item 4 says ``oaf.dequeue_job()`` mints the bound credential. It cannot do that usefully: it takes
any queued kind and returns no trigger or key, so a trigger worker calling it would take M18's
``file_sweep`` jobs (and a sweeper the firings), and nothing would ever finish either, because it
has no finish. The split is the one 0020 made for event jobs and Ruling T15 made for sign-up key
jobs: each consumer takes only its own kind, with the fields it needs, and finishes what it took.
The binding itself is exactly the amendment's.

All three definers are owned by ``oaf_minting``, which owns every definer that creates a bearer row.
It already holds ``SELECT, INSERT`` on ``oaf.jobs``, the ``UPDATE`` columns 0020 granted, and
``UPDATE (revoked)`` on ``oaf.credentials`` (M1's revision 0026).
"""

from alembic import op

from oaf_api.db.guard.manifest import MINTING, WORKER

revision = "0025_firing_jobs"
down_revision = "0024_triggers_definer_tenant"
branch_labels = None
depends_on = None

ENQUEUE_FIRING = "oaf.enqueue_firing_job_row(uuid, text, uuid, text, uuid)"
DEQUEUE_FIRING = "oaf.dequeue_firing_job(text)"
FINISH_FIRING = "oaf.finish_firing_job(uuid, boolean)"

TABLE = (
    # The dequeue cancels a firing job of a tenant that is no longer active: two columns.
    f"GRANT SELECT (tenant_id, state) ON oaf.tenant_links TO {MINTING}",
    "ALTER TABLE oaf.jobs ADD COLUMN trigger_id uuid",
    "ALTER TABLE oaf.jobs ADD COLUMN firing_key text",
    "ALTER TABLE oaf.jobs ADD COLUMN secret_id uuid",
    """ALTER TABLE oaf.jobs ADD CONSTRAINT jobs_firing_shape CHECK (
    CASE
      WHEN kind IN ('schedule_firing', 'email_firing', 'test_firing')
        THEN trigger_id IS NOT NULL AND firing_key IS NOT NULL AND secret_id IS NULL
      WHEN kind = 'watcher_poll'
        THEN trigger_id IS NOT NULL AND firing_key IS NULL
      ELSE trigger_id IS NULL AND firing_key IS NULL AND secret_id IS NULL
    END)""",
    # A slot, a message or a test press is one job however often it is enqueued.
    "CREATE UNIQUE INDEX jobs_one_per_firing ON oaf.jobs (tenant_id, trigger_id, kind, firing_key) "
    "WHERE firing_key IS NOT NULL",
    "CREATE INDEX jobs_firing_due_idx ON oaf.jobs (kind, created_at, id) "
    "WHERE trigger_id IS NOT NULL AND state IN ('queued', 'taken')",
)

DEFINERS = (
    # A169. The tenant, trigger, key and secret are the calling M11 definer's, read from its own
    # rows; the same firing enqueued again answers the job it already has.
    """CREATE FUNCTION oaf.enqueue_firing_job_row(p_tenant uuid, p_kind text, p_trigger uuid,
    p_firing_key text, p_secret uuid)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  new_job uuid;
BEGIN
  IF p_tenant IS NULL OR p_trigger IS NULL OR p_kind IS NULL
     OR p_kind NOT IN ('schedule_firing', 'watcher_poll', 'email_firing', 'test_firing') THEN
    RAISE EXCEPTION 'enqueue_firing_job_row: invalid argument' USING ERRCODE = '22023';
  END IF;
  IF p_kind = 'watcher_poll' THEN
    IF p_firing_key IS NOT NULL THEN
      RAISE EXCEPTION 'enqueue_firing_job_row: a watcher poll takes no firing key'
        USING ERRCODE = '22023';
    END IF;
    INSERT INTO oaf.jobs (tenant_id, kind, trigger_id, secret_id)
    VALUES (p_tenant, p_kind, p_trigger, p_secret)
    RETURNING id INTO new_job;
    RETURN new_job;
  END IF;
  IF p_firing_key IS NULL OR p_firing_key = '' OR length(p_firing_key) > 300
     OR p_secret IS NOT NULL THEN
    RAISE EXCEPTION 'enqueue_firing_job_row: invalid argument' USING ERRCODE = '22023';
  END IF;
  INSERT INTO oaf.jobs AS q (tenant_id, kind, trigger_id, firing_key)
  VALUES (p_tenant, p_kind, p_trigger, p_firing_key)
  ON CONFLICT (tenant_id, trigger_id, kind, firing_key) WHERE firing_key IS NOT NULL DO NOTHING
  RETURNING q.id INTO new_job;
  IF new_job IS NULL THEN
    SELECT q.id INTO new_job
      FROM oaf.jobs q
     WHERE q.tenant_id = p_tenant AND q.trigger_id = p_trigger AND q.kind = p_kind
       AND q.firing_key = p_firing_key;
  END IF;
  RETURN new_job;
END
$$""",
    # One firing job of one kind, due or with its lease run out, and a job credential bound to it
    # in the job's own tenant; the lease is the credential's 15 minutes.
    """CREATE FUNCTION oaf.dequeue_firing_job(p_kind text)
RETURNS TABLE (job_id uuid, job_tenant_id uuid, trigger_id uuid, firing_key text, secret_id uuid,
               attempts integer, credential text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  taken record;
  bearer text;
  minted uuid;
  bound jsonb;
  lapsed integer;
BEGIN
  IF p_kind IS NULL
     OR p_kind NOT IN ('schedule_firing', 'watcher_poll', 'email_firing', 'test_firing') THEN
    RAISE EXCEPTION 'dequeue_firing_job: invalid argument' USING ERRCODE = '22023';
  END IF;
  -- M11's handler and worker login only (M01 names it for M11's firing definers): a role SET by
  -- another login, the owner or the cluster administrator takes no firing and no credential.
  IF session_user <> 'oaf_worker' THEN
    RAISE EXCEPTION 'dequeue_firing_job: only the trigger worker takes a firing job'
      USING ERRCODE = '42501';
  END IF;
  -- A firing of a tenant that is no longer active starts nothing: cancelled here, never handed
  -- out, and a credential an earlier dequeue minted for it is revoked with it.
  WITH gone AS (
    UPDATE oaf.jobs q SET state = 'cancelled', lease_until = NULL
     WHERE q.kind = p_kind AND q.state IN ('queued', 'taken')
       AND NOT EXISTS (SELECT 1 FROM oaf.tenant_links l
                        WHERE l.tenant_id = q.tenant_id AND l.state = 'active')
    RETURNING q.credential_id
  )
  UPDATE oaf.credentials c SET revoked = true
    FROM gone WHERE c.credential_id = gone.credential_id AND NOT c.revoked;
  WITH gone AS (
    UPDATE oaf.jobs q SET state = 'cancelled', lease_until = NULL
     WHERE q.kind = p_kind AND q.state = 'taken' AND q.lease_until < now() AND q.attempts >= 10
    RETURNING q.credential_id
  )
  UPDATE oaf.credentials c SET revoked = true
    FROM gone WHERE c.credential_id = gone.credential_id AND NOT c.revoked;
  GET DIAGNOSTICS lapsed = ROW_COUNT;
  IF lapsed > 0 THEN
    RAISE WARNING 'dequeue_firing_job: % firing job(s) cancelled after their last attempt lapsed',
      lapsed;
  END IF;
  SELECT q.id, q.tenant_id, q.kind, q.trigger_id, q.firing_key, q.secret_id, q.attempts,
         q.credential_id
    INTO taken
    FROM oaf.jobs q
   WHERE q.kind = p_kind
     AND ((q.state = 'queued' AND (q.not_before IS NULL OR q.not_before <= now()))
          OR (q.state = 'taken'
              AND q.lease_until + LEAST(interval '5 seconds' * power(2, q.attempts - 1),
                                        interval '1 hour') <= now()))
     -- In the selecting statement itself: a suspension committed after the cancellation above
     -- still hands nothing out.
     AND EXISTS (SELECT 1 FROM oaf.tenant_links l
                  WHERE l.tenant_id = q.tenant_id AND l.state = 'active')
   ORDER BY q.created_at, q.id
   LIMIT 1
   FOR UPDATE OF q SKIP LOCKED;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  IF taken.trigger_id IS NULL THEN
    RAISE EXCEPTION 'dequeue_firing_job: the job names no trigger' USING ERRCODE = '42501';
  END IF;
  -- The earlier holder of a lapsed lease loses its credential before the new one exists.
  IF taken.credential_id IS NOT NULL THEN
    UPDATE oaf.credentials c SET revoked = true
     WHERE c.credential_id = taken.credential_id AND NOT c.revoked;
  END IF;
  IF taken.kind = 'watcher_poll' THEN
    bound := jsonb_build_object('trigger_id', taken.trigger_id);
    IF taken.secret_id IS NOT NULL THEN
      bound := bound || jsonb_build_object('secret_id', taken.secret_id);
    END IF;
  ELSE
    IF taken.firing_key IS NULL THEN
      RAISE EXCEPTION 'dequeue_firing_job: the job names no firing key' USING ERRCODE = '42501';
    END IF;
    bound := jsonb_build_object('trigger_id', taken.trigger_id, 'firing_key', taken.firing_key);
  END IF;
  bearer := 'oafj_ten_' || replace(taken.tenant_id::text, '-', '') || '_'
            || replace(gen_random_uuid()::text, '-', '')
            || replace(gen_random_uuid()::text, '-', '');
  BEGIN
    INSERT INTO oaf.credentials AS c (hash, tenant_id, kind, subject_id, expires_at,
                                      bound_source_kind, bound_source_id, bound_scope)
    VALUES (encode(sha256(convert_to(bearer, 'UTF8')), 'hex'), taken.tenant_id, 'job', taken.id,
            now() + interval '15 minutes', taken.kind, taken.id, bound)
    RETURNING c.credential_id INTO minted;
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'dequeue_firing_job: that credential already exists' USING ERRCODE = '23505';
  END;
  UPDATE oaf.jobs
     SET state = 'taken', taken_at = now(), attempts = oaf.jobs.attempts + 1,
         lease_until = now() + interval '15 minutes', not_before = NULL, credential_id = minted
   WHERE id = taken.id;
  job_id := taken.id;
  job_tenant_id := taken.tenant_id;
  trigger_id := taken.trigger_id;
  firing_key := taken.firing_key;
  secret_id := taken.secret_id;
  attempts := taken.attempts + 1;
  credential := bearer;
  RETURN NEXT;
END
$$""",
    # The firing job this transaction's credential was minted for: done, back to the queue after
    # a back-off of 5 s doubling to at most an hour, or cancelled after the tenth attempt; and the
    # credential is revoked either way.
    """CREATE FUNCTION oaf.finish_firing_job(p_job uuid, p_ok boolean) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  job record;
  outcome text;
BEGIN
  IF p_job IS NULL OR p_ok IS NULL THEN
    RAISE EXCEPTION 'finish_firing_job: invalid argument' USING ERRCODE = '22023';
  END IF;
  IF session_user <> 'oaf_worker' THEN
    RAISE EXCEPTION 'finish_firing_job: only the trigger worker finishes a firing job'
      USING ERRCODE = '42501';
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
   WHERE q.id = p_job AND q.trigger_id IS NOT NULL AND q.state = 'taken'
     AND caller IS NOT NULL AND q.credential_id = caller
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'finish_firing_job: not a job this credential holds' USING ERRCODE = '42501';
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
  UPDATE oaf.credentials c SET revoked = true WHERE c.credential_id = caller;
  RETURN outcome;
END
$$""",
    # 0020's body, less every firing job: those are taken only through oaf.dequeue_firing_job,
    # bound to their row. A firing job always names its trigger (jobs_firing_shape).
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
     AND q.trigger_id IS NULL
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
)

STATEMENTS = (
    *TABLE,
    f"GRANT {MINTING} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {MINTING}",
    f"SET ROLE {MINTING}",
    *DEFINERS,
    f"REVOKE EXECUTE ON FUNCTION {ENQUEUE_FIRING} FROM PUBLIC",
    f"REVOKE EXECUTE ON FUNCTION {DEQUEUE_FIRING} FROM PUBLIC",
    f"REVOKE EXECUTE ON FUNCTION {FINISH_FIRING} FROM PUBLIC",
    # The trigger service's firing worker runs as the worker login.
    f"GRANT EXECUTE ON FUNCTION {DEQUEUE_FIRING} TO {WORKER}",
    f"GRANT EXECUTE ON FUNCTION {FINISH_FIRING} TO {WORKER}",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {MINTING}",
    f"REVOKE {MINTING} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
