# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An alert's workflow delivery job and its bound credential (oaf-api#64; glue#372, P4S-40).

An alert whose rule's channel is ``workflow`` is delivered by starting that rule's workflow at its
published version. The start runs under a ``job`` credential **bound to the rule**, which M1's
``authorize`` admits for ``workflow.run`` on that one workflow and nothing else (``links.py``), and
which oaf-orchestrator's ``start_run`` holds to ``current_published``.

* **``oaf.jobs`` gains ``alert_id``, ``alert_rule_id`` and ``workflow_id``**, written only by
  ``oaf.enqueue_alert_job(uuid)`` (M13's revision ``0015_alert_jobs``, which reads them from M13's
  own rows). A ``CHECK`` ties them to the kind: an ``alert_workflow`` job has all three, every
  other job none. A unique index on the alert makes one alert one job however often it is queued.
* **``oaf.dequeue_alert_job()``** takes one due alert job and mints its credential: ``job``,
  ``bound_source_kind`` ``alert_rule``, ``bound_source_id`` the rule, subject the job, 15 minutes,
  ``bound_scope`` ``{"alert_rule_id", "workflow_id"}`` as uuid text, copied from the job row and
  never from a caller. It answers the alert and the workflow beside the credential. A lapsed
  lease's earlier credential is revoked before the new one exists; a job of a tenant that is no
  longer ``active`` is cancelled, never handed out.
* **``oaf.finish_alert_job(uuid, boolean)``**: done, back to the queue with the back-off every
  dequeue uses, or cancelled after the tenth attempt; only the job's own live credential may
  finish it, and it is revoked in the same transaction.
* **``oaf.dequeue_job()`` no longer takes an alert job**, which it would hand out with a plain
  credential that M1 refuses ``workflow.run``.

Both definers refuse every session user but the event worker's login, which raises the alerts and
runs this job. **Why its own dequeue** (ruling, recorded in the pull request): the reason
``0025_firing_jobs`` gives. ``oaf.dequeue_job()`` takes any queued kind, returns no binding fields
and has no finish, so a worker calling it would take other consumers' jobs and leave its own
unfinished. The binding is the one ``links.py`` reads.
"""

from alembic import op

from oaf_api.db.guard.manifest import MINTING, WORKER

revision = "0031_alert_jobs"
down_revision = "0030_job_kind_marker"
branch_labels = None
depends_on = None

DEQUEUE = "oaf.dequeue_alert_job()"
FINISH = "oaf.finish_alert_job(uuid, boolean)"

TABLE = (
    "ALTER TABLE oaf.jobs ADD COLUMN alert_id uuid",
    "ALTER TABLE oaf.jobs ADD COLUMN alert_rule_id uuid",
    "ALTER TABLE oaf.jobs ADD COLUMN workflow_id uuid",
    """ALTER TABLE oaf.jobs ADD CONSTRAINT jobs_alert_shape CHECK (
    CASE
      WHEN kind = 'alert_workflow'
        THEN alert_id IS NOT NULL AND alert_rule_id IS NOT NULL AND workflow_id IS NOT NULL
      ELSE alert_id IS NULL AND alert_rule_id IS NULL AND workflow_id IS NULL
    END)""",
    "CREATE UNIQUE INDEX jobs_one_per_alert ON oaf.jobs (tenant_id, alert_id) "
    "WHERE kind = 'alert_workflow'",
)

DEFINERS = (
    """CREATE FUNCTION oaf.dequeue_alert_job()
RETURNS TABLE (job_id uuid, job_tenant_id uuid, alert_id uuid, workflow_id uuid,
               attempts integer, credential text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  taken record;
  bearer text;
  minted uuid;
  lapsed integer;
BEGIN
  -- The event worker's login only: a role SET by another login, the owner or the cluster
  -- administrator takes no alert job and no credential.
  IF session_user <> 'oaf_worker' THEN
    RAISE EXCEPTION 'dequeue_alert_job: only the event worker takes an alert job'
      USING ERRCODE = '42501';
  END IF;
  WITH gone AS (
    UPDATE oaf.jobs q SET state = 'cancelled', lease_until = NULL
     WHERE q.kind = 'alert_workflow' AND q.state IN ('queued', 'taken')
       AND NOT EXISTS (SELECT 1 FROM oaf.tenant_links l
                        WHERE l.tenant_id = q.tenant_id AND l.state = 'active')
    RETURNING q.credential_id
  )
  UPDATE oaf.credentials c SET revoked = true
    FROM gone WHERE c.credential_id = gone.credential_id AND NOT c.revoked;
  WITH gone AS (
    UPDATE oaf.jobs q SET state = 'cancelled', lease_until = NULL
     WHERE q.kind = 'alert_workflow' AND q.state = 'taken' AND q.lease_until < now()
       AND q.attempts >= 10
    RETURNING q.credential_id
  )
  UPDATE oaf.credentials c SET revoked = true
    FROM gone WHERE c.credential_id = gone.credential_id AND NOT c.revoked;
  GET DIAGNOSTICS lapsed = ROW_COUNT;
  IF lapsed > 0 THEN
    RAISE WARNING 'dequeue_alert_job: % alert job(s) cancelled after their last attempt', lapsed;
  END IF;
  SELECT q.id, q.tenant_id, q.alert_id, q.alert_rule_id, q.workflow_id, q.attempts,
         q.credential_id
    INTO taken
    FROM oaf.jobs q
   WHERE q.kind = 'alert_workflow'
     AND ((q.state = 'queued' AND (q.not_before IS NULL OR q.not_before <= now()))
          OR (q.state = 'taken'
              AND q.lease_until + LEAST(interval '5 seconds' * power(2, q.attempts - 1),
                                        interval '1 hour') <= now()))
     AND EXISTS (SELECT 1 FROM oaf.tenant_links l
                  WHERE l.tenant_id = q.tenant_id AND l.state = 'active')
   ORDER BY q.created_at, q.id
   LIMIT 1
   FOR UPDATE OF q SKIP LOCKED;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  -- The earlier holder of a lapsed lease loses its credential before the new one exists.
  IF taken.credential_id IS NOT NULL THEN
    UPDATE oaf.credentials c SET revoked = true
     WHERE c.credential_id = taken.credential_id AND NOT c.revoked;
  END IF;
  bearer := 'oafj_ten_' || replace(taken.tenant_id::text, '-', '') || '_'
            || replace(gen_random_uuid()::text, '-', '')
            || replace(gen_random_uuid()::text, '-', '');
  BEGIN
    INSERT INTO oaf.credentials AS c (hash, tenant_id, kind, subject_id, expires_at,
                                      bound_source_kind, bound_source_id, bound_scope)
    VALUES (encode(sha256(convert_to(bearer, 'UTF8')), 'hex'), taken.tenant_id, 'job', taken.id,
            now() + interval '15 minutes', 'alert_rule', taken.alert_rule_id,
            jsonb_build_object('alert_rule_id', taken.alert_rule_id::text,
                               'workflow_id', taken.workflow_id::text))
    RETURNING c.credential_id INTO minted;
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'dequeue_alert_job: that credential already exists' USING ERRCODE = '23505';
  END;
  UPDATE oaf.jobs
     SET state = 'taken', taken_at = now(), attempts = oaf.jobs.attempts + 1,
         lease_until = now() + interval '15 minutes', not_before = NULL, credential_id = minted
   WHERE id = taken.id AND kind = 'alert_workflow';
  job_id := taken.id;
  job_tenant_id := taken.tenant_id;
  alert_id := taken.alert_id;
  workflow_id := taken.workflow_id;
  attempts := taken.attempts + 1;
  credential := bearer;
  RETURN NEXT;
END
$$""",
    """CREATE FUNCTION oaf.finish_alert_job(p_job uuid, p_ok boolean) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  job record;
  outcome text;
BEGIN
  IF p_job IS NULL OR p_ok IS NULL THEN
    RAISE EXCEPTION 'finish_alert_job: invalid argument' USING ERRCODE = '22023';
  END IF;
  IF session_user <> 'oaf_worker' THEN
    RAISE EXCEPTION 'finish_alert_job: only the event worker finishes an alert job'
      USING ERRCODE = '42501';
  END IF;
  SELECT c.credential_id INTO caller
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind = 'job'
     AND c.bound_source_kind = 'alert_rule';
  SELECT q.id, q.attempts INTO job
    FROM oaf.jobs q
   WHERE q.id = p_job AND q.kind = 'alert_workflow' AND q.state = 'taken'
     AND caller IS NOT NULL AND q.credential_id = caller
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'finish_alert_job: not a job this credential holds' USING ERRCODE = '42501';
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
   WHERE id = job.id AND kind = 'alert_workflow';
  UPDATE oaf.credentials c SET revoked = true WHERE c.credential_id = caller;
  RETURN outcome;
END
$$""",
    # 0030's body, less every alert job: those are taken only through oaf.dequeue_alert_job.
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
     AND q.kind <> 'oauth_refresh' AND q.kind <> 'alert_workflow' AND q.trigger_id IS NULL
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
$$""",
)

STATEMENTS = (
    *TABLE,
    f"GRANT {MINTING} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {MINTING}",
    f"SET ROLE {MINTING}",
    *DEFINERS,
    f"REVOKE EXECUTE ON FUNCTION {DEQUEUE} FROM PUBLIC",
    f"REVOKE EXECUTE ON FUNCTION {FINISH} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {DEQUEUE} TO {WORKER}",
    f"GRANT EXECUTE ON FUNCTION {FINISH} TO {WORKER}",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {MINTING}",
    f"REVOKE {MINTING} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
