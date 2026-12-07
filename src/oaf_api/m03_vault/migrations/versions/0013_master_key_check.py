# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Each local master key carries a key check, so a restore can prove a backup holds *that* key
(oaf-api#118, round-1 finding 1 on oaf-api#280).

``restore_from_backup`` exists for the case where the key file is gone, and in that case it had
nothing to compare an upload against: any 32 bytes sealed under any passphrase and naming the right
key id were written back, the vault opened on them, new wraps went under the wrong bytes, and the
genuine backup was then refused because a key file was already there. The sealed backup is
authenticated by its passphrase, which proves who sealed it and nothing about which key is inside.

So every local master key now records a **key check** when it is created: HMAC-SHA256 under the key
itself over a fixed label and the key id (``lifecycle.key_check``). It is a commitment to the key,
not key material: 32 bytes that only the key can reproduce, from which the key cannot be derived.
A restore recomputes it from the uploaded bytes and refuses ``vault.backup_invalid`` unless it
matches. A KMS key never leaves the KMS and cannot be restored, so a KMS key records none.

* ``master_keys.key_check bytea``, NULL or exactly 32 bytes. Nullable because a key created before
  this revision has none and nothing can compute one without the key file; such a key is restored
  only over an identical key file already on the volume, never into a gap (``lifecycle``).
* **A111** ``create_initial_master_key`` takes the check as a sixth argument and stores it with the
  row. **A112** ``register_master_key`` takes it as a second. Both refuse ``request.validation``
  unless a local key brings exactly 32 bytes and a KMS key brings NULL, so a caller that forgets it
  cannot create a local key that a restore could never authenticate. A changed argument list is a
  new function, so each is dropped and created again; bodies otherwise unchanged.
* ``master_key_check(text)`` (list A number to be assigned in the contract): the one key's check,
  ``STABLE``, executable by ``oaf_vault_service`` alone (class V), because restore is M17's command
  with no credential and reads only under M3's own service login. NULL for an unknown key and for
  a key with no check. A125's result is unchanged: the check goes to the one caller that compares
  it, not to every operator read.

The owner role makes the function changes under ``SET ROLE`` (the momentary grant of oaf-api#21),
as ``0007``-``0009`` do: only it may drop its own functions, and creating them as that role keeps
the owner and the grantor the same on a fresh install and on an upgrade. The column is added first,
by the migration role that owns the table.

The definers are plain string literals, because the guard reads their expected bodies from this
file's own text.
"""

from alembic import op

revision = "0013_master_key_check"
# After oaf-api#277's 0012_setup_key_worker, which landed first on the same parent.
down_revision = "0012_setup_key_worker"
branch_labels = None
depends_on = None

OWNER = "oaf_vault_installation"

OLD_A111 = "m03_vault.create_initial_master_key(text, text, bytea, interval, boolean)"
A111 = "m03_vault.create_initial_master_key(text, text, bytea, interval, boolean, bytea)"
OLD_A112 = "m03_vault.register_master_key(text)"
A112 = "m03_vault.register_master_key(text, bytea)"
CHECK_READ = "m03_vault.master_key_check(text)"

SCHEMA_CHANGES = (
    "ALTER TABLE m03_vault.master_keys ADD COLUMN key_check bytea "
    "CONSTRAINT master_keys_key_check_length "
    "CHECK (key_check IS NULL OR octet_length(key_check) = 32)",
)

DEFINERS: tuple[str, ...] = (
    # A111, with the key check: 0002's body, plus the check validated against p_kms and stored.
    """CREATE FUNCTION m03_vault.create_initial_master_key(p_setup_token_hash text,
                                                    p_key_id text, p_wrapped bytea,
                                                    p_rotation_period interval, p_kms boolean,
                                                    p_key_check bytea)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller text;
BEGIN
  IF session_user = 'oaf_app' THEN
    IF COALESCE(oaf.current_credential_is_operator(), false) THEN
      caller := 'operator';
    ELSIF p_setup_token_hash IS NOT NULL THEN
      IF COALESCE(oaf.check_setup_token(p_setup_token_hash), false) THEN
        caller := 'setup';
      END IF;
    END IF;
  END IF;
  IF caller IS NULL THEN
    RAISE EXCEPTION 'create_initial_master_key: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_key_id IS NULL OR p_key_id !~ '^mk-[0-9a-f]{12}$'
     OR p_wrapped IS NULL OR octet_length(p_wrapped) < 1 OR octet_length(p_wrapped) > 4096
     OR p_rotation_period IS NULL OR p_rotation_period <= interval '0'
     OR p_kms IS NULL
     OR (p_kms AND p_key_check IS NOT NULL)
     OR (NOT p_kms AND COALESCE(octet_length(p_key_check), 0) <> 32) THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  LOCK TABLE m03_vault.vault_state IN SHARE ROW EXCLUSIVE MODE;
  IF EXISTS (SELECT 1 FROM m03_vault.master_keys)
     OR EXISTS (SELECT 1 FROM m03_vault.installation_keys)
     OR EXISTS (SELECT 1 FROM m03_vault.installation_secrets)
     OR EXISTS (SELECT 1 FROM m03_vault.tenant_keys) THEN
    RAISE EXCEPTION 'vault.master_key_exists' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO m03_vault.master_keys (key_id, state, activated_at, rotation_due_at, key_check)
  VALUES (p_key_id, 'active', now(), now() + p_rotation_period, p_key_check);
  INSERT INTO m03_vault.vault_state (id, active_key_id, active_installation_key_version, kms)
  VALUES (1, p_key_id, 1, p_kms)
  ON CONFLICT (id) DO NOTHING;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'vault.master_key_exists' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO m03_vault.installation_keys (key_version, master_key_id, wrapped_dek, encryptions,
                                           state)
  VALUES (1, p_key_id, p_wrapped, 0, 'active');
  INSERT INTO m03_vault.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
  VALUES (gen_random_uuid(), NULL, 'vault.master_key.activated', 'system', caller,
          jsonb_build_object('key_id', p_key_id));
END
$$""",
    # A112, with the key check: 0003's body, plus the check validated against vault_state.kms
    # (read under the same FOR UPDATE) and stored with the pending row.
    """CREATE FUNCTION m03_vault.register_master_key(p_key_id text, p_key_check bytea)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller text;
  active text;
  hosted boolean;
  due timestamptz;
BEGIN
  IF session_user = 'oaf_vault_service' THEN
    caller := 'vault_service';
  ELSIF session_user = 'oaf_app' THEN
    IF COALESCE(oaf.current_credential_is_operator(), false) THEN
      caller := 'operator';
    END IF;
  END IF;
  IF caller IS NULL THEN
    RAISE EXCEPTION 'register_master_key: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_key_id IS NULL OR p_key_id !~ '^mk-[0-9a-f]{12}$' THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT s.active_key_id, s.kms INTO active, hosted
    FROM m03_vault.vault_state s WHERE s.id = 1 FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'vault.key_not_found' USING ERRCODE = 'P0001';
  END IF;
  IF (hosted AND p_key_check IS NOT NULL)
     OR (NOT hosted AND COALESCE(octet_length(p_key_check), 0) <> 32) THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  IF caller = 'vault_service' THEN
    SELECT k.rotation_due_at INTO due FROM m03_vault.master_keys k WHERE k.key_id = active;
    IF NOT COALESCE(due <= now(), false) THEN
      RAISE EXCEPTION 'register_master_key: rotation not due' USING ERRCODE = '42501';
    END IF;
  END IF;
  IF EXISTS (SELECT 1 FROM m03_vault.tenant_keys t WHERE t.master_key_id <> active)
     OR EXISTS (SELECT 1 FROM m03_vault.installation_keys i WHERE i.master_key_id <> active) THEN
    RAISE EXCEPTION 'vault.rotation_in_progress' USING ERRCODE = 'P0001';
  END IF;
  IF EXISTS (SELECT 1 FROM m03_vault.master_keys k WHERE k.key_id = p_key_id) THEN
    RAISE EXCEPTION 'vault.master_key_exists' USING ERRCODE = 'P0001';
  END IF;
  UPDATE m03_vault.master_keys k SET state = 'destroyed', destroyed_at = now()
   WHERE k.state = 'pending';
  INSERT INTO m03_vault.master_keys (key_id, state, key_check)
  VALUES (p_key_id, 'pending', p_key_check);
END
$$""",
    # The one key's check, for restore under M3's service login (class V) and nobody else.
    """CREATE FUNCTION m03_vault.master_key_check(p_key_id text)
RETURNS bytea
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  found_check bytea;
BEGIN
  IF session_user IS DISTINCT FROM 'oaf_vault_service' THEN
    RAISE EXCEPTION 'master_key_check: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_key_id IS NULL OR p_key_id !~ '^mk-[0-9a-f]{12}$' THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT k.key_check INTO found_check FROM m03_vault.master_keys k WHERE k.key_id = p_key_id;
  RETURN found_check;
END
$$""",
)

STATEMENTS = (
    *SCHEMA_CHANGES,
    f"GRANT {OWNER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA m03_vault TO {OWNER}",
    f"SET ROLE {OWNER}",
    f"DROP FUNCTION {OLD_A111}",
    f"DROP FUNCTION {OLD_A112}",
    *DEFINERS,
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in (A111, A112, CHECK_READ)),
    f"GRANT EXECUTE ON FUNCTION {A111} TO oaf_app",
    f"GRANT EXECUTE ON FUNCTION {A112} TO oaf_app, oaf_vault_service",
    f"GRANT EXECUTE ON FUNCTION {CHECK_READ} TO oaf_vault_service",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA m03_vault FROM {OWNER}",
    f"REVOKE {OWNER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
