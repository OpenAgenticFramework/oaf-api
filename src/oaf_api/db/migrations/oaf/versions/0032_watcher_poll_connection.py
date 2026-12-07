# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A watcher poll's job carries the connection it polls (oaf-api#566; M11 P4S-30).

A **connector watcher** polls a service's API with a connection's secret. M5 answers
``get_watcher_connection`` for exactly the connection the poll's own binding names, and reads that
binding from the credential in scope rather than from anything the caller sends — so the binding has
to carry it, and today it cannot: ``0028`` tied ``oaf.jobs.connection_id`` to kind ``oauth_refresh``
alone, and A169 has no parameter for it.

* **``oaf.jobs`` admits a connection on a ``watcher_poll``.** ``jobs_oauth_refresh_shape`` becomes
  ``jobs_connection_shape``: **required** for ``oauth_refresh``, **allowed** for ``watcher_poll``,
  forbidden for every other kind. What this check cannot say is that a poll of a *connector* watcher
  **has** one: whether a watcher polls a URL or a connection is in M11's own ``watchers`` row, which
  this schema may not read (rule 4). So the table admits a watcher poll with no connection, which is
  exactly the sample watcher, and a connector poll that reached here without one would be refused by
  M5 rather than by the table.
* **A169 gains ``p_connection``**, written only for a ``watcher_poll`` and refused on every other
  kind, as ``p_secret`` already is.

  **It is dropped and recreated rather than replaced, and that is not a style choice.** The pinned
  signature is ``(uuid,text,uuid,text,uuid)``; adding a sixth parameter **with a default** creates a
  *second* function, and then every existing five-argument call — M11's ``0005`` and ``0006``
  bodies, which are pinned and must not change — becomes **ambiguous** and raises. With the
  five-argument
  form dropped, those bodies resolve to the new one unchanged, which
  ``test_a_five_argument_call_still_works_after_the_drop`` holds.

  **A ``DROP`` takes the function's grants with it**, so the ``EXECUTE`` that ``0026`` gave M11's
  definer owner is granted again here. Without that the guard would be right and the install broken:
  M11's enqueue definers would fail at the first poll, and nothing before that would say so.
* **``oaf.dequeue_firing_job`` carries it into the binding**: ``bound_scope`` gains
  ``connection_id`` for a watcher poll that has one, and the connection is answered beside the
  trigger and the secret so the worker needs no read of ``oaf.jobs``. Its pinned ``TABLE(...)``
  result gains a column.

  **This one is dropped and recreated too, and it had to be measured to be known.** It was written
  as ``CREATE OR REPLACE`` — the shape every earlier revision of this function used — and the
  migrate step answered:

  ``cannot change return type of existing function / Row type defined by OUT parameters is
  different``

  A replacement in place cannot add a column to a ``RETURNS TABLE``, so the signature is dropped
  and created, **and its grants go with it** exactly as A169's do: the ``EXECUTE`` the trigger
  worker's login holds is granted again here. ``oaf_worker``'s grant is not: ``0027`` revoked it,
  and a function created here starts with none, which is the same end state by a different route.

Nothing here widens what a credential may do: the binding is read from the job row the calling M11
definer wrote, never from an argument of the dequeue, and M5 is what compares a request against it.
"""

from alembic import op

from oaf_api.db.guard.manifest import M11_DEFINER, MINTING, TRIGGERS_WORKER

revision = "0032_watcher_poll_connection"
down_revision = "0031_alert_jobs"
branch_labels = None
depends_on = None

OLD_ENQUEUE = "oaf.enqueue_firing_job_row(uuid, text, uuid, text, uuid)"
ENQUEUE = "oaf.enqueue_firing_job_row(uuid, text, uuid, text, uuid, uuid)"
DEQUEUE_SIG = "oaf.dequeue_firing_job(text)"

TABLE = (
    "ALTER TABLE oaf.jobs DROP CONSTRAINT jobs_oauth_refresh_shape",
    "ALTER TABLE oaf.jobs ADD CONSTRAINT jobs_connection_shape CHECK ("
    "CASE kind WHEN 'oauth_refresh' THEN connection_id IS NOT NULL "
    "WHEN 'watcher_poll' THEN true "
    "ELSE connection_id IS NULL END)",
)

# 0025's A169 with p_connection added: written for a watcher poll alone, refused on every other
# kind as p_secret is. The five-argument form is dropped above, so M11's unchanged bodies resolve
# here.
ENQUEUE_ROW = """CREATE FUNCTION oaf.enqueue_firing_job_row(p_tenant uuid, p_kind text,
    p_trigger uuid, p_firing_key text, p_secret uuid, p_connection uuid DEFAULT NULL)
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
    INSERT INTO oaf.jobs (tenant_id, kind, trigger_id, secret_id, connection_id)
    VALUES (p_tenant, p_kind, p_trigger, p_secret, p_connection)
    RETURNING id INTO new_job;
    RETURN new_job;
  END IF;
  IF p_firing_key IS NULL OR p_firing_key = '' OR length(p_firing_key) > 300
     OR p_secret IS NOT NULL OR p_connection IS NOT NULL THEN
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
$$"""

# 0027's body with the connection carried into the binding and answered. Every other line is
# 0027's. Created rather than replaced: see the module docstring -- a ``RETURNS TABLE`` cannot gain
# a column in place.
DEQUEUE = """CREATE FUNCTION oaf.dequeue_firing_job(p_kind text)
RETURNS TABLE (job_id uuid, job_tenant_id uuid, trigger_id uuid, firing_key text, secret_id uuid,
               connection_id uuid, attempts integer, credential text)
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
  SELECT q.id, q.tenant_id, q.kind, q.trigger_id, q.firing_key, q.secret_id, q.connection_id,
         q.attempts, q.credential_id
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
    -- P4S-30: the connection a connector watcher polls, from the job row M11's own definer wrote.
    -- M5 admits get_watcher_connection for this one connection and refuses every other.
    IF taken.connection_id IS NOT NULL THEN
      bound := bound || jsonb_build_object('connection_id', taken.connection_id);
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
  connection_id := taken.connection_id;
  attempts := taken.attempts + 1;
  credential := bearer;
  RETURN NEXT;
END
$$"""

STATEMENTS = (
    *TABLE,
    f"GRANT {MINTING} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {MINTING}",
    f"SET ROLE {MINTING}",
    f"DROP FUNCTION {OLD_ENQUEUE}",
    ENQUEUE_ROW,
    f"DROP FUNCTION {DEQUEUE_SIG}",
    DEQUEUE,
    # Each drop above took its function's grants with it, so both are granted again: A169's to
    # M11's definer owner (0026's), and the dequeue's to the trigger worker's login (0027's).
    f"REVOKE EXECUTE ON FUNCTION {ENQUEUE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {ENQUEUE} TO {M11_DEFINER}",
    f"REVOKE EXECUTE ON FUNCTION {DEQUEUE_SIG} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {DEQUEUE_SIG} TO {TRIGGERS_WORKER}",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {MINTING}",
    f"REVOKE {MINTING} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
