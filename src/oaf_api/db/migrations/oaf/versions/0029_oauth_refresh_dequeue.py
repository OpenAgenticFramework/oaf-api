# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The OAuth refresh job's own dequeue and finish (oaf-api#43, phase 3 Task 2a).

``0028`` left every ``oauth_refresh`` job out of ``oaf.dequeue_job()``: the generic dequeue would
hand one out with a plain ``job`` credential to whichever worker asked, and none of them refreshes a
token. This revision adds the one consumer's two functions, owned by the minting role as every
other dequeue is:

* **``oaf.dequeue_oauth_refresh_job()``** takes one due refresh job ``FOR UPDATE SKIP LOCKED``
  (queued and past its back-off, or taken with its lease run out), cancels instead of handing out
  one whose tenant is no longer ``active`` or that has had its ten attempts, and mints a ``job``
  credential **bound to that row**: ``bound_source_kind`` ``oauth_refresh``, ``bound_source_id``
  the job, subject the job, 10 minutes. Its ``bound_scope`` is the connection and the two secret
  handles M5's ``oaf.oauth_refresh_binding`` answers for it (the token set and the OAuth app's
  client secret), so M1's ``authorize`` admits it for that one connection and those two secrets
  and nothing else (M1's ``links.py``). A lapsed lease's earlier credential is revoked
  before the new one exists. Every statement names ``kind = 'oauth_refresh'``.
* **``oaf.finish_oauth_refresh_job(uuid, boolean)``** marks the job done, or returns it to the
  queue with the same back-off as the other dequeues (``cancelled`` after the tenth attempt), and
  revokes the credential. Only the job's own live credential may finish it.

Both are **executable by the API login alone** and refuse every other session user: the refresh
reads a connection's token set and writes a new one through M3, and M3 and its master key run in
the API process only. ``oaf.enqueue_due_oauth_refreshes()`` (A82, M5's) is granted to the API login
in M5's chain for the same reason: the refresh loop runs beside the vault.
"""

from alembic import op

from oaf_api.db.guard.manifest import MINTING

revision = "0029_oauth_refresh_dequeue"
down_revision = "0028_oauth_refresh_jobs"
branch_labels = None
depends_on = None

DEQUEUE = "oaf.dequeue_oauth_refresh_job()"
FINISH = "oaf.finish_oauth_refresh_job(uuid, boolean)"

DEFINERS = (
    """CREATE FUNCTION oaf.dequeue_oauth_refresh_job()
RETURNS TABLE (job_id uuid, job_tenant_id uuid, connection_id uuid, attempts integer,
               credential text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  taken record;
  bearer text;
  minted uuid;
  bound jsonb;
  lapsed integer;
BEGIN
  -- The API login only: the refresh runs beside the vault. A role SET by another login, the owner
  -- or the cluster administrator takes no job and no credential.
  IF session_user <> 'oaf_app' THEN
    RAISE EXCEPTION 'dequeue_oauth_refresh_job: only the API takes a refresh job'
      USING ERRCODE = '42501';
  END IF;
  -- A refresh for a tenant that is no longer active is cancelled here, never handed out, and a
  -- credential an earlier dequeue minted for it is revoked with it.
  WITH gone AS (
    UPDATE oaf.jobs q SET state = 'cancelled', lease_until = NULL
     WHERE q.kind = 'oauth_refresh' AND q.state IN ('queued', 'taken')
       AND NOT EXISTS (SELECT 1 FROM oaf.tenant_links l
                        WHERE l.tenant_id = q.tenant_id AND l.state = 'active')
    RETURNING q.credential_id
  )
  UPDATE oaf.credentials c SET revoked = true
    FROM gone WHERE c.credential_id = gone.credential_id AND NOT c.revoked;
  WITH gone AS (
    UPDATE oaf.jobs q SET state = 'cancelled', lease_until = NULL
     WHERE q.kind = 'oauth_refresh' AND q.state = 'taken' AND q.lease_until < now()
       AND q.attempts >= 10
    RETURNING q.credential_id
  )
  UPDATE oaf.credentials c SET revoked = true
    FROM gone WHERE c.credential_id = gone.credential_id AND NOT c.revoked;
  GET DIAGNOSTICS lapsed = ROW_COUNT;
  IF lapsed > 0 THEN
    RAISE WARNING 'dequeue_oauth_refresh_job: % refresh job(s) cancelled after their last attempt',
      lapsed;
  END IF;
  SELECT q.id, q.tenant_id, q.connection_id, q.attempts, q.credential_id
    INTO taken
    FROM oaf.jobs q
   WHERE q.kind = 'oauth_refresh'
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
  IF taken.connection_id IS NULL THEN
    RAISE EXCEPTION 'dequeue_oauth_refresh_job: the job names no connection'
      USING ERRCODE = '42501';
  END IF;
  -- The earlier holder of a lapsed lease loses its credential before the new one exists.
  IF taken.credential_id IS NOT NULL THEN
    UPDATE oaf.credentials c SET revoked = true
     WHERE c.credential_id = taken.credential_id AND NOT c.revoked;
  END IF;
  -- The connection and its two handles, read through M5's own definer; a handle that is missing
  -- (no consent yet, or the OAuth app deleted) is left out, so authorize admits nothing for it.
  SELECT jsonb_strip_nulls(jsonb_build_object(
           'connection_id', taken.connection_id,
           'connection_secret_id', b.connection_secret_id,
           'client_secret_id', b.client_secret_id))
    INTO bound
    FROM oaf.oauth_refresh_binding(taken.tenant_id, taken.connection_id) b;
  IF bound IS NULL THEN
    bound := jsonb_build_object('connection_id', taken.connection_id);
  END IF;
  bearer := 'oafj_ten_' || replace(taken.tenant_id::text, '-', '') || '_'
            || replace(gen_random_uuid()::text, '-', '')
            || replace(gen_random_uuid()::text, '-', '');
  BEGIN
    INSERT INTO oaf.credentials AS c (hash, tenant_id, kind, subject_id, expires_at,
                                      bound_source_kind, bound_source_id, bound_scope)
    VALUES (encode(sha256(convert_to(bearer, 'UTF8')), 'hex'), taken.tenant_id, 'job', taken.id,
            now() + interval '10 minutes', 'oauth_refresh', taken.id, bound)
    RETURNING c.credential_id INTO minted;
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'dequeue_oauth_refresh_job: that credential already exists'
      USING ERRCODE = '23505';
  END;
  UPDATE oaf.jobs
     SET state = 'taken', taken_at = now(), attempts = oaf.jobs.attempts + 1,
         lease_until = now() + interval '10 minutes', not_before = NULL, credential_id = minted
   WHERE id = taken.id AND kind = 'oauth_refresh';
  job_id := taken.id;
  job_tenant_id := taken.tenant_id;
  connection_id := taken.connection_id;
  attempts := taken.attempts + 1;
  credential := bearer;
  RETURN NEXT;
END
$$""",
    """CREATE FUNCTION oaf.finish_oauth_refresh_job(p_job uuid, p_ok boolean) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  job record;
  outcome text;
BEGIN
  IF p_job IS NULL OR p_ok IS NULL THEN
    RAISE EXCEPTION 'finish_oauth_refresh_job: invalid argument' USING ERRCODE = '22023';
  END IF;
  IF session_user <> 'oaf_app' THEN
    RAISE EXCEPTION 'finish_oauth_refresh_job: only the API finishes a refresh job'
      USING ERRCODE = '42501';
  END IF;
  SELECT c.credential_id INTO caller
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind = 'job'
     AND c.bound_source_kind = 'oauth_refresh';
  SELECT q.id, q.attempts INTO job
    FROM oaf.jobs q
   WHERE q.id = p_job AND q.kind = 'oauth_refresh' AND q.state = 'taken'
     AND caller IS NOT NULL AND q.credential_id = caller
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'finish_oauth_refresh_job: not a job this credential holds'
      USING ERRCODE = '42501';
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
   WHERE id = job.id AND kind = 'oauth_refresh';
  UPDATE oaf.credentials c SET revoked = true WHERE c.credential_id = caller;
  RETURN outcome;
END
$$""",
)

STATEMENTS = (
    f"GRANT {MINTING} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {MINTING}",
    f"SET ROLE {MINTING}",
    *DEFINERS,
    f"REVOKE EXECUTE ON FUNCTION {DEQUEUE} FROM PUBLIC",
    f"REVOKE EXECUTE ON FUNCTION {FINISH} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {DEQUEUE} TO oaf_app",
    f"GRANT EXECUTE ON FUNCTION {FINISH} TO oaf_app",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {MINTING}",
    f"REVOKE {MINTING} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
