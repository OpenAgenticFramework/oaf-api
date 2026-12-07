# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A107 takes the tenant's deletion lock: M3's half of the deleted-tenant lock (oaf-api#125).

``0004_signup_keys`` re-read the tenant's state inside the key's own ``INSERT``, which narrowed the
window and left it open (recorded on oaf-api#116, accepted as a residual there): a self-deletion
that has run M2's A62 and not yet committed is invisible to that statement, the key goes in, and
the deletion's key destruction -- which cannot see an uncommitted row either -- leaves it behind.

The ruling on oaf-api#125 (2026-11-01) closes it with one transaction-level advisory lock that both
sides take, ``pg_advisory_xact_lock(7, hashtext(<tenant uuid>::text))``: M2's A62 in
M2's revision ``0013_deletion_lock`` and this body here. No table privilege and no new list-A row,
so M3's fixed grant list stays fixed; ``oaf_vault_lifecycle`` still holds ``SELECT`` and nothing
else on ``oaf.tenant_links``.

**Where it is taken:** after the sign-up row is locked ``FOR UPDATE`` -- the tenant is not known
before that -- and before the tenant's state is read. The state check and the insert both come
after it, so whichever transaction holds the lock first is fully ordered before the other:

* the deletion first: this waits, and once it commits the next statement here sees ``deleted``
  and answers ``vault.tenant_deleted``;
* the key first: A62 waits, and once the key commits the deletion's later
  ``M03.destroy_tenant_keys`` reads it and removes it.

The lock is re-taken on the second call of the transaction (the stored key), which is a no-op for
a lock this transaction already holds. The body is otherwise ``0004``'s, and the comment inside it
that recorded the open window now says why it is closed. Replaced in place, so owner, grants and
configuration are unchanged; ``oaf_owner`` acts as ``oaf_vault_lifecycle`` for the one statement
under the momentary grant (oaf-api#21).

On a database upgraded from v0.1.0 the guard's passes before this chain still see ``0004``'s body,
which ``DefinerPin.replaces`` accepts until this revision has run.
"""

from alembic import op

revision = "0008_signup_key_lock"
down_revision = "0007_destroy_keys_in_oaf"
branch_labels = None
depends_on = None

# A107 (T12, T16, T17): the signed-up tenant's first key. No tenant argument: the row names the
# tenant, and the key handed in was wrapped for whatever tenant the caller believed, so a key built
# for another tenant is stored under this row's tenant and simply never opens. The row is locked
# FOR UPDATE before anything else, which is what makes the fast path and the job idempotent against
# each other: the loser re-reads the row the winner just marked and is told already_created. A
# deleted tenant is refused, and the deletion lock orders that refusal against a deletion still in
# flight.
CREATE_SIGNUP_KEY = """CREATE OR REPLACE FUNCTION m03_vault.create_signup_tenant_key(
    p_lifecycle uuid, p_wrapped bytea, p_master_key text)
RETURNS TABLE (outcome text, target_tenant uuid, active_master_key text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
  row_state text;
  link_state text;
  active text;
BEGIN
  SELECT o.target_tenant_id, o.key_state INTO target, row_state
    FROM oaf.lifecycle_ops o
   WHERE o.id = p_lifecycle AND o.op = 'create' AND o."by" = 'signup'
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
    RETURN QUERY SELECT 'already_created'::text, target, NULL::text;
    RETURN;
  END IF;
  SELECT s.active_key_id INTO active FROM m03_vault.vault_state s WHERE s.id = 1 FOR SHARE;
  IF active IS NULL THEN
    RAISE EXCEPTION 'vault.unavailable' USING ERRCODE = 'P0001';
  END IF;
  IF p_wrapped IS NULL THEN
    RETURN QUERY SELECT NULL::text, target, active;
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
    RETURN QUERY SELECT 'already_created'::text, target, active;
    RETURN;
  END;
  UPDATE oaf.lifecycle_ops o SET key_state = 'key_created' WHERE o.id = p_lifecycle;
  RETURN QUERY SELECT 'created'::text, target, active;
END
$$"""

STATEMENTS = (
    "GRANT oaf_vault_lifecycle TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA m03_vault TO oaf_vault_lifecycle",
    "SET ROLE oaf_vault_lifecycle",
    CREATE_SIGNUP_KEY,
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA m03_vault FROM oaf_vault_lifecycle",
    "REVOKE oaf_vault_lifecycle FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
