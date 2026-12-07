# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The firing-job dequeue and finish move to the trigger service's own login (oaf-triggers#24).

``oaf.dequeue_firing_job(text)`` and ``oaf.finish_firing_job(uuid, boolean)`` (``0025``) admitted
``oaf_worker`` as their one session user, because no trigger-only login existed. ``oaf_worker`` is
shared by four services, so any of them could take a firing job and the credential minted for it.
The coordinator's ruling on oaf-triggers#24 gives the trigger service its own logins, as oaf-api#406
gave the maintenance services theirs:

* **Both bodies are replaced in place**, as their owner (the minting role, which keeps owner and
  configuration), with one change each: the session user they admit is ``oaf_triggers_worker``.
  Every other login, ``oaf_worker`` included, and a role ``SET`` by the owner or the cluster
  administrator, is refused (42501).
* **``EXECUTE`` moves**: granted to ``oaf_triggers_worker``, revoked from ``oaf_worker``. The grant
  is made by the owner under the momentary grant (oaf-api#21).
* **What the firing loop needs besides**, under a firing job's credential: ``oaf.current_tenant()``,
  which the walls of M11's tables call, and ``USAGE`` on this schema. ``current_credential_kind``
  is granted in M1's chain (its revision 0038), the one that last replaced it.

The login is created by ``oaf-migrate bootstrap``, with its password file, before any migration
runs, on a fresh install and on an existing one (``bootstrap._maintenance_logins_upgrade``).
"""

from alembic import op

from oaf_api.db.guard.manifest import MINTING, TRIGGERS_WORKER, WORKER

revision = "0027_triggers_logins"
down_revision = "0026_firing_job_row_grant"
branch_labels = None
depends_on = None

DEQUEUE_FIRING = "oaf.dequeue_firing_job(text)"
FINISH_FIRING = "oaf.finish_firing_job(uuid, boolean)"

DEFINERS = (
    # 0025's body; the session user it admits is the trigger service's firing login.
    """CREATE OR REPLACE FUNCTION oaf.dequeue_firing_job(p_kind text)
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
  -- The trigger service's firing login only (oaf-triggers#24): a role SET by another login, the
  -- owner or the cluster administrator takes no firing and no credential.
  IF session_user <> 'oaf_triggers_worker' THEN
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
    # 0025's body; the same one change.
    """CREATE OR REPLACE FUNCTION oaf.finish_firing_job(p_job uuid, p_ok boolean) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  job record;
  outcome text;
BEGIN
  IF p_job IS NULL OR p_ok IS NULL THEN
    RAISE EXCEPTION 'finish_firing_job: invalid argument' USING ERRCODE = '22023';
  END IF;
  IF session_user <> 'oaf_triggers_worker' THEN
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
)

STATEMENTS = (
    f"GRANT USAGE ON SCHEMA oaf TO {TRIGGERS_WORKER}",
    f"GRANT EXECUTE ON FUNCTION oaf.current_tenant() TO {TRIGGERS_WORKER}",
    f"GRANT {MINTING} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {MINTING}",
    f"SET ROLE {MINTING}",
    *DEFINERS,
    f"GRANT EXECUTE ON FUNCTION {DEQUEUE_FIRING} TO {TRIGGERS_WORKER}",
    f"GRANT EXECUTE ON FUNCTION {FINISH_FIRING} TO {TRIGGERS_WORKER}",
    f"REVOKE EXECUTE ON FUNCTION {DEQUEUE_FIRING} FROM {WORKER}",
    f"REVOKE EXECUTE ON FUNCTION {FINISH_FIRING} FROM {WORKER}",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {MINTING}",
    f"REVOKE {MINTING} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
