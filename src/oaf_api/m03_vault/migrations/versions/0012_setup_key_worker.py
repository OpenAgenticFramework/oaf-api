# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3's sign-up key path keys the first workspace too (oaf-api#242).

Coordinator ruling on oaf-api#277 (2026-11-05), option A: the first workspace's tenant key is
deferred exactly as a signed-up tenant's is: it is not made in the first admin's transaction, and
the route runs a key-worker pass right after that transaction commits. (When this revision was
written the master key was setup step 3, after the first workspace; the ruling of 2026-11-05 on
oaf-api#242 moved its creation into ``createFirstAdmin``, before the admin is written, and left the
deferral as it was.) M2's ``0019_first_key_deferred`` writes the first
workspace's ``create`` row ``by = 'setup'`` in state ``pending_key`` and enqueues the job through
A106; ``oaf/0018_setup_key_pending`` lets that row carry a key state. What is left is here, in the
two definers that named ``by = 'signup'`` because a sign-up was the only pending row there could be:

* **A106** ``oaf.enqueue_signup_key_job(uuid)`` accepts a ``create`` row by ``setup`` as it accepts
  one by ``signup``, and its restore branch finds a pending row of either. Nothing else changes: the
  row must be of **this** transaction, so the job and the row can never name different tenants.
  Replaced in place, as ``oaf_minting``.
* **A107** ``m03_vault.create_signup_tenant_key(uuid, bytea, text)`` accepts a ``setup`` row **that
  carries a key state** -- a first workspace whose key was deferred -- and still refuses one that
  does not (``vault.lifecycle_row_invalid``, the contract suite's "non-signup row"): a ``setup`` row
  with no key state was keyed in its own transaction and is not this definer's. It **answers which
  kind of row it was** in a fourth column, ``created_by``. That is the only way the key worker can
  file the entry where contract M03 section 2 (*Where another tenant's key change is audited*,
  oaf-api#212) puts a first admin's key -- the installation stream -- because ``oaf_vault_service``
  holds no grant on any table and so can learn the row's creator only as a definer's answer. A
  function's result type cannot change in place, so this one is dropped and created again under the
  same owner (``oaf_vault_lifecycle``) and re-granted to ``oaf_vault_service`` alone, exactly as
  ``0004`` and ``0008`` left it. The body is otherwise ``0008``'s, deletion lock included.

**A108 needs nothing.** ``dequeue_tenant_key_job`` keys on the job kind and the row's
``key_state``, never on ``by``, so it leases the first workspace's job already.

**A126 is deliberately not widened.** ``pending_signup_key_count`` is the health check's count of
sign-up keys that should exist by now and do not. A first workspace's key is made by the pass that
follows ``createFirstAdmin``, or by the worker's next pass if that one fails, so it is not a sign-up
key the health check should be counting; widening the count would only blur what it measures.

On a database upgraded from a release, A106's pin owes ``0004``'s body and A107's owes ``0004``'s or
``0008``'s, whichever that database holds, at every guard pass before this revision runs.
"""

from alembic import op

revision = "0012_setup_key_worker"
down_revision = "0003_rotation_definers"
branch_labels = None
depends_on = None

A106 = "oaf.enqueue_signup_key_job(uuid)"
A107 = "m03_vault.create_signup_tenant_key(uuid, bytea, text)"

# A106 (T13, T16): 0004's body, accepting the first workspace's row.
ENQUEUE_KEY_JOB = """CREATE OR REPLACE FUNCTION oaf.enqueue_signup_key_job(p_lifecycle uuid)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
  op_name text;
  by_name text;
  signup_row uuid;
  job_id uuid;
BEGIN
  SELECT o.target_tenant_id, o.op, o."by" INTO target, op_name, by_name
    FROM oaf.lifecycle_ops o
   WHERE o.id = p_lifecycle AND o.txid = pg_current_xact_id();
  IF target IS NULL THEN
    RAISE EXCEPTION 'vault.lifecycle_row_invalid' USING ERRCODE = 'P0001';
  END IF;
  IF op_name = 'create' AND by_name IN ('signup', 'setup') THEN
    signup_row := p_lifecycle;
  ELSIF op_name = 'restore' THEN
    SELECT o.id INTO signup_row
      FROM oaf.lifecycle_ops o
     WHERE o.target_tenant_id = target AND o.op = 'create'
       AND o."by" IN ('signup', 'setup')
       AND o.key_state = 'pending_key'
     ORDER BY o.created_at, o.id
     LIMIT 1;
  END IF;
  IF signup_row IS NULL THEN
    RAISE EXCEPTION 'vault.lifecycle_row_invalid' USING ERRCODE = 'P0001';
  END IF;
  SELECT j.id INTO job_id
    FROM oaf.jobs j
   WHERE j.kind = 'create_tenant_key' AND j.lifecycle_id = signup_row
     AND j.state IN ('queued', 'taken')
   LIMIT 1;
  IF job_id IS NOT NULL THEN
    RETURN job_id;
  END IF;
  INSERT INTO oaf.jobs (tenant_id, kind, lifecycle_id)
  VALUES (target, 'create_tenant_key', signup_row)
  RETURNING id INTO job_id;
  RETURN job_id;
END
$$"""

# A107 (T12, T16, T17): 0008's body, accepting the first workspace's row and answering its creator.
CREATE_SIGNUP_KEY = """CREATE FUNCTION m03_vault.create_signup_tenant_key(
    p_lifecycle uuid, p_wrapped bytea, p_master_key text)
RETURNS TABLE (outcome text, target_tenant uuid, active_master_key text,
               created_by text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
  row_state text;
  link_state text;
  active text;
  creator text;
BEGIN
  SELECT o.target_tenant_id, o.key_state, o."by" INTO target, row_state, creator
    FROM oaf.lifecycle_ops o
   WHERE o.id = p_lifecycle AND o.op = 'create'
     AND (o."by" = 'signup' OR (o."by" = 'setup' AND o.key_state IS NOT NULL))
   FOR UPDATE;
  IF target IS NULL THEN
    RAISE EXCEPTION 'vault.lifecycle_row_invalid' USING ERRCODE = 'P0001';
  END IF;
  -- The deleted-tenant lock, shared with M2's A62 (the self-deletion) and held to commit.
  -- Everything below reads the tenant's state after it, so a deletion is either committed before
  -- the check or waits until this key is committed and then destroys it.
  PERFORM pg_advisory_xact_lock(7, hashtext(target::text));
  SELECT l.state INTO link_state FROM oaf.tenant_links l WHERE l.tenant_id = target;
  IF link_state = 'deleted' THEN
    RAISE EXCEPTION 'vault.tenant_deleted' USING ERRCODE = 'P0001';
  END IF;
  IF row_state IS DISTINCT FROM 'pending_key'
     OR EXISTS (SELECT 1 FROM m03_vault.tenant_keys k WHERE k.tenant_id = target) THEN
    RETURN QUERY SELECT 'already_created'::text, target, NULL::text, creator;
    RETURN;
  END IF;
  SELECT s.active_key_id INTO active FROM m03_vault.vault_state s WHERE s.id = 1 FOR SHARE;
  IF active IS NULL THEN
    RAISE EXCEPTION 'vault.unavailable' USING ERRCODE = 'P0001';
  END IF;
  IF p_wrapped IS NULL THEN
    RETURN QUERY SELECT NULL::text, target, active, creator;
    RETURN;
  END IF;
  IF p_master_key IS DISTINCT FROM active THEN
    RAISE EXCEPTION 'vault.rotation_in_progress' USING ERRCODE = 'P0001';
  END IF;
  BEGIN
    -- The state is re-read by the insert itself as well. Under the lock above this can no longer
    -- disagree with the check at the top, because no self-deletion can commit in between; it is
    -- kept so a deletion that bypassed the lock would still be refused here rather than keyed.
    INSERT INTO m03_vault.tenant_keys (tenant_id, key_version, master_key_id, wrapped_dek)
    SELECT target, 1, p_master_key, p_wrapped
     WHERE NOT EXISTS (SELECT 1 FROM oaf.tenant_links l
                        WHERE l.tenant_id = target AND l.state = 'deleted');
    IF NOT FOUND THEN
      RAISE EXCEPTION 'vault.tenant_deleted' USING ERRCODE = 'P0001';
    END IF;
    INSERT INTO m03_vault.tenant_key_state (tenant_id, current_key_version) VALUES (target, 1);
  EXCEPTION WHEN unique_violation THEN
    -- The row lock above orders the two callers, so this is unreachable through them; it is here
    -- so that no path can ever answer a raw unique-key error instead of already_created (T16).
    RETURN QUERY SELECT 'already_created'::text, target, active, creator;
    RETURN;
  END;
  UPDATE oaf.lifecycle_ops o SET key_state = 'key_created' WHERE o.id = p_lifecycle;
  RETURN QUERY SELECT 'created'::text, target, active, creator;
END
$$"""

# The momentary grant (oaf-api#21), one owner at a time.
STATEMENTS = (
    "GRANT oaf_minting, oaf_vault_lifecycle TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_minting",
    "GRANT CREATE ON SCHEMA m03_vault TO oaf_vault_lifecycle",
    "SET ROLE oaf_minting",
    ENQUEUE_KEY_JOB,
    "RESET ROLE",
    "SET ROLE oaf_vault_lifecycle",
    f"DROP FUNCTION {A107}",
    CREATE_SIGNUP_KEY,
    f"REVOKE EXECUTE ON FUNCTION {A107} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {A107} TO oaf_vault_service",
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA m03_vault FROM oaf_vault_lifecycle",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_minting",
    "REVOKE oaf_minting, oaf_vault_lifecycle FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
