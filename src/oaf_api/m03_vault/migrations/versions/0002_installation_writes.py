# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3 installation-scope writes, first part: A111, A120, A121, A122 (contract M03 section 2,
*Installation-scope writes*; owner decision 2026-11-01, oaf-api#11; oaf-api#115).

The installation tables grant no privilege to any application role, ``tenant_keys`` is behind the
``FORCE`` tenant wall, and ``outbox``'s policy admits no row whose ``tenant_id`` is NULL. So the
master key's life goes through ``SECURITY DEFINER`` functions owned by ``oaf_vault_installation``
(``NOLOGIN BYPASSRLS``), which owns those functions and nothing else. This migration creates that
owner's grants and four of its definers; A112-A119 follow in the next sub-issue under the same
owner.

* **A111** ``create_initial_master_key``: the first master key, its ``vault_state`` row (with
  ``kms``, set here once and never updated) and installation key version 1, under a ``SHARE ROW
  EXCLUSIVE`` lock on ``vault_state`` so that of two concurrent initialisers exactly one commits and
  the other is told ``vault.master_key_exists``, never a unique-key error.
* **A120** ``confirm_master_key_backup``: sets ``backup_confirmed_at`` once.
* **A121** ``destroy_retired_master_key``: re-checks every part of ADR 0016 point 3a under
  ``vault_state`` ``FOR UPDATE`` and names each failing part in the detail.
* **A122** ``rotation_counts``: counts only.

**Callers.** Every body checks its caller before it reads anything, with the classes M03 names: V
is ``session_user = 'oaf_vault_service'``; O is ``session_user = 'oaf_app'`` with
``oaf.current_credential_is_operator()``; S (A111 only) is ``session_user = 'oaf_app'`` with
``oaf.check_setup_token(<hash>)``. Anything else is SQLSTATE ``42501`` with no effect. Each check is
nested rather than joined with ``AND``: SQL does not promise the order in which ``AND`` evaluates
its operands, and plpgsql plans a condition when it first reaches it, so a joined condition could
ask A46 or A33 for a caller that the session check had already ruled out.

**A33 is late-bound.** ``oaf.check_setup_token(text)`` is created by M17's setup migration
(oaf-api#18), which runs after this module's, so EXECUTE on it is granted to this owner there.
plpgsql resolves the call when the statement runs, and A111 reaches it only when a hash is
presented, so an operator or a caller with no hash never touches it. Until then a presented hash
fails for want of the function, which is the refusing direction.

**Events** are one ``outbox`` row each with ``tenant_id`` NULL, a fixed type and the payload of
contract M03 section 4. A definer cannot see who the operator is beyond the class it verified (its
owner holds EXECUTE on A46 alone, by design), so ``actor_kind`` is ``system`` and ``actor_id`` names
that class (``operator`` or ``setup``), as M2's definers name the authority they verified.

**Refusals.** Domain refusals are SQLSTATE ``P0001`` with the message set to the M03 error code;
malformed arguments are ``request.validation``. No message, detail or hint carries a wrapped key, a
ciphertext, a nonce or a token hash: A121's detail names only which conditions failed.

Each definer is written out whole in one plain string so the coverage guard reads its expected
body from this file.
"""

from alembic import op

revision = "0002_installation_writes"
# The m03_vault chain on main is 0001_vault -> 0004_signup_keys (oaf-api#116 landed first); 0003
# belongs to oaf-api#117. Whichever lands after this moves its down_revision onto this one.
down_revision = "0004_signup_keys"
branch_labels = None
depends_on = None

OWNER = "oaf_vault_installation"

SCHEMA_CHANGES = (
    # Hosted KMS or a local key file: set once by A111, never updated. No default: no installation
    # has shipped, so there is no row to backfill, and a row without it would be a guess.
    "ALTER TABLE m03_vault.vault_state ADD COLUMN kms boolean NOT NULL",
    # Installation-scope events carry no tenant (contract M03 section 1: the outbox is tenant and
    # installation). The tenant policy still admits no NULL row to any application role, because
    # NULL = current_tenant() is never true; only this BYPASSRLS owner writes one.
    "ALTER TABLE m03_vault.outbox ALTER COLUMN tenant_id DROP NOT NULL",
)

DEFINERS: tuple[str, ...] = (
    # A111: the first master key. Operator (O) or a valid setup token (S). The table lock is taken
    # before the emptiness check so that the check of a second initialiser runs only after the
    # first has committed or rolled back; ON CONFLICT on the vault_state row is the backstop, so
    # no path answers a unique-key error.
    """CREATE FUNCTION m03_vault.create_initial_master_key(p_setup_token_hash text,
                                                    p_key_id text, p_wrapped bytea,
                                                    p_rotation_period interval, p_kms boolean)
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
     OR p_kms IS NULL THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  LOCK TABLE m03_vault.vault_state IN SHARE ROW EXCLUSIVE MODE;
  IF EXISTS (SELECT 1 FROM m03_vault.master_keys)
     OR EXISTS (SELECT 1 FROM m03_vault.installation_keys)
     OR EXISTS (SELECT 1 FROM m03_vault.installation_secrets)
     OR EXISTS (SELECT 1 FROM m03_vault.tenant_keys) THEN
    RAISE EXCEPTION 'vault.master_key_exists' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO m03_vault.master_keys (key_id, state, activated_at, rotation_due_at)
  VALUES (p_key_id, 'active', now(), now() + p_rotation_period);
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
    # A120: the backup of a pending or active key confirmed, once. The update itself is the
    # once-only test (backup_confirmed_at IS NULL), so of two concurrent confirmations the second
    # re-reads the row the first set and writes no second event.
    """CREATE FUNCTION m03_vault.confirm_master_key_backup(p_key_id text)
RETURNS timestamptz
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  admitted boolean := false;
  confirmed timestamptz;
BEGIN
  IF session_user = 'oaf_app' THEN
    admitted := COALESCE(oaf.current_credential_is_operator(), false);
  END IF;
  IF NOT admitted THEN
    RAISE EXCEPTION 'confirm_master_key_backup: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_key_id IS NULL OR p_key_id !~ '^mk-[0-9a-f]{12}$' THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM m03_vault.vault_state s WHERE s.id = 1) THEN
    RAISE EXCEPTION 'vault.key_not_found' USING ERRCODE = 'P0001';
  END IF;
  UPDATE m03_vault.master_keys k SET backup_confirmed_at = now()
   WHERE k.key_id = p_key_id AND k.state IN ('pending', 'active')
     AND k.backup_confirmed_at IS NULL
  RETURNING k.backup_confirmed_at INTO confirmed;
  IF FOUND THEN
    INSERT INTO m03_vault.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
    VALUES (gen_random_uuid(), NULL, 'vault.master_key_backup.confirmed', 'system', 'operator',
            jsonb_build_object('key_id', p_key_id));
    RETURN confirmed;
  END IF;
  SELECT k.backup_confirmed_at INTO confirmed
    FROM m03_vault.master_keys k
   WHERE k.key_id = p_key_id AND k.state IN ('pending', 'active');
  IF NOT FOUND THEN
    RAISE EXCEPTION 'vault.key_not_found' USING ERRCODE = 'P0001';
  END IF;
  RETURN confirmed;
END
$$""",
    # A121: a retired key destroyed once every part of ADR 0016 point 3a holds, re-checked under
    # vault_state FOR UPDATE, so no activation, re-wrap or wrap moves a row while it counts. Every
    # failing part is collected before refusing, so the detail names all of them. A key whose
    # retired_at is somehow NULL fails retention and grace rather than passing them.
    """CREATE FUNCTION m03_vault.destroy_retired_master_key(p_key_id text, p_retention interval,
                                                     p_grace interval)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  admitted boolean := false;
  active text;
  hosted boolean;
  key_state text;
  retired timestamptz;
  failing text[] := ARRAY[]::text[];
BEGIN
  IF session_user = 'oaf_app' THEN
    admitted := COALESCE(oaf.current_credential_is_operator(), false);
  END IF;
  IF NOT admitted THEN
    RAISE EXCEPTION 'destroy_retired_master_key: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_key_id IS NULL OR p_key_id !~ '^mk-[0-9a-f]{12}$'
     OR p_retention IS NULL OR p_retention <= interval '0'
     OR p_grace IS NULL OR p_grace <= interval '0' THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT s.active_key_id, s.kms INTO active, hosted
    FROM m03_vault.vault_state s WHERE s.id = 1 FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'vault.key_not_found' USING ERRCODE = 'P0001';
  END IF;
  SELECT k.state, k.retired_at INTO key_state, retired
    FROM m03_vault.master_keys k WHERE k.key_id = p_key_id FOR UPDATE;
  IF key_state IS DISTINCT FROM 'retired' THEN
    RAISE EXCEPTION 'vault.key_not_found' USING ERRCODE = 'P0001';
  END IF;
  IF EXISTS (SELECT 1 FROM m03_vault.tenant_keys t WHERE t.master_key_id = p_key_id)
     OR EXISTS (SELECT 1 FROM m03_vault.installation_keys i WHERE i.master_key_id = p_key_id) THEN
    failing := failing || 'rows'::text;
  END IF;
  IF COALESCE(retired + p_retention > now(), true) THEN
    failing := failing || 'retention'::text;
  END IF;
  IF COALESCE(retired + p_grace > now(), true) THEN
    failing := failing || 'grace'::text;
  END IF;
  IF hosted IS NOT TRUE
     AND (SELECT k.backup_confirmed_at FROM m03_vault.master_keys k
           WHERE k.key_id = active) IS NULL THEN
    failing := failing || 'backup'::text;
  END IF;
  IF cardinality(failing) > 0 THEN
    RAISE EXCEPTION 'vault.destroy_condition_not_met' USING ERRCODE = 'P0001',
      DETAIL = array_to_string(failing, ',');
  END IF;
  UPDATE m03_vault.master_keys k SET state = 'destroyed', destroyed_at = now()
   WHERE k.key_id = p_key_id;
  INSERT INTO m03_vault.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
  VALUES (gen_random_uuid(), NULL, 'vault.master_key.destroyed', 'system', 'operator',
          jsonb_build_object('key_id', p_key_id));
END
$$""",
    # A122: how far a rotation has got. Counts and the active key id only; never a wrap, a
    # ciphertext or the id of any other key. V for vault_health and rotation_progress, which take
    # no ctx; O for getMasterKeyRotation.
    """CREATE FUNCTION m03_vault.rotation_counts()
RETURNS TABLE (active_key_id text, tenant_keys_off_active bigint,
               installation_keys_off_active bigint, installation_secrets_off_active bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  admitted boolean := false;
  active text;
  active_version integer;
BEGIN
  IF session_user = 'oaf_vault_service' THEN
    admitted := true;
  ELSIF session_user = 'oaf_app' THEN
    admitted := COALESCE(oaf.current_credential_is_operator(), false);
  END IF;
  IF NOT admitted THEN
    RAISE EXCEPTION 'rotation_counts: caller not admitted' USING ERRCODE = '42501';
  END IF;
  SELECT s.active_key_id, s.active_installation_key_version INTO active, active_version
    FROM m03_vault.vault_state s WHERE s.id = 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'vault.key_not_found' USING ERRCODE = 'P0001';
  END IF;
  RETURN QUERY
    SELECT active,
           (SELECT count(*) FROM m03_vault.tenant_keys t WHERE t.master_key_id <> active),
           (SELECT count(*) FROM m03_vault.installation_keys i WHERE i.master_key_id <> active),
           (SELECT count(*) FROM m03_vault.installation_secrets x
             WHERE x.key_version <> active_version);
END
$$""",
)

SIGNATURES = (
    "m03_vault.create_initial_master_key(text, text, bytea, interval, boolean)",
    "m03_vault.confirm_master_key_backup(text)",
    "m03_vault.destroy_retired_master_key(text, interval, interval)",
    "m03_vault.rotation_counts()",
)

GRANTS = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    # The owner (contract M03, *Installation-scope writes*): these grants and nothing else. USAGE
    # on the two schemas is what Postgres requires to reach an object in them and carries no
    # privilege on any object; m03_vault for its tables, oaf for A46 (and A33, granted by M17).
    # EXECUTE on A46 is granted in M1's chain, which creates it
    # (its revision 0006_vault_owner_operator_check). No DELETE anywhere.
    f"GRANT USAGE ON SCHEMA m03_vault, oaf TO {OWNER}",
    f"GRANT SELECT, INSERT, UPDATE ON m03_vault.master_keys, m03_vault.vault_state TO {OWNER}",
    "GRANT SELECT, INSERT, UPDATE (master_key_id, wrapped_dek, encryptions, state, retired_at) "
    f"ON m03_vault.installation_keys TO {OWNER}",
    "GRANT SELECT, UPDATE (key_version, nonce, ciphertext) "
    f"ON m03_vault.installation_secrets TO {OWNER}",
    f"GRANT SELECT, UPDATE (master_key_id, wrapped_dek) ON m03_vault.tenant_keys TO {OWNER}",
    f"GRANT INSERT ON m03_vault.outbox TO {OWNER}",
    # Who may run what (README list A rows 111, 120-122).
    "GRANT EXECUTE ON FUNCTION "
    "m03_vault.create_initial_master_key(text, text, bytea, interval, boolean) TO oaf_app",
    "GRANT EXECUTE ON FUNCTION m03_vault.confirm_master_key_backup(text) TO oaf_app",
    "GRANT EXECUTE ON FUNCTION m03_vault.destroy_retired_master_key(text, interval, interval) "
    "TO oaf_app",
    "GRANT EXECUTE ON FUNCTION m03_vault.rotation_counts() TO oaf_app, oaf_vault_service",
)

# The momentary grant (oaf-api#21): oaf_owner holds ADMIN OPTION on the owner role, takes SET for
# the ownership change alone and gives it back, with CREATE on the schema for the same moment.
OWNERS = (
    f"GRANT {OWNER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA m03_vault TO {OWNER}",
    *(f"ALTER FUNCTION {sig} OWNER TO {OWNER}" for sig in SIGNATURES),
    f"REVOKE CREATE ON SCHEMA m03_vault FROM {OWNER}",
    f"REVOKE {OWNER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*SCHEMA_CHANGES, *DEFINERS, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
