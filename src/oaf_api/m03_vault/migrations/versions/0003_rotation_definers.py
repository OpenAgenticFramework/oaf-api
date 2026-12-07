# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3 installation-scope writes, second part: A112-A119 (contract M03 section 2, *Installation-scope
writes*; owner decision 2026-11-01, oaf-api#11; oaf-api#117).

Master-key rotation, the re-wrap of every installation and tenant key onto the new master key, and
installation-key rotation with its re-encryption pass. Same owner as A111 and A120-A122,
``oaf_vault_installation``, whose grants (``m03_vault/0002_installation_writes``) already cover
every statement here: nothing is added to them.

* **A112** ``register_master_key``: a new key ``pending``; any earlier pending key ``destroyed``.
* **A113** ``activate_master_key``: the pending key active, the active one retired, both events.
* **A114** ``master_rewrap_batch``: the next keys off the active master key, for the re-wrap pass.
* **A115** ``rewrap_tenant_key`` and **A116** ``rewrap_installation_key``: one row's new wrap,
  stored only while the row is still on the old master key.
* **A117** ``begin_installation_key_rotation``: the next installation key version active.
* **A118** ``installation_reencrypt_batch``: the next installation secrets off the active version,
  each with its own key's wrap and the active one's.
* **A119** ``reencrypt_installation_secret``: one secret's new ciphertext, stored only while its
  version and nonce are still the old ones.

**Callers.** As in 0002: V is ``session_user = 'oaf_vault_service'``; O is ``session_user =
'oaf_app'`` with ``oaf.current_credential_is_operator()``, nested so A46 is asked only about
``oaf_app``. Anything else is SQLSTATE ``42501`` with no effect. ``oaf_app`` is never granted
A114-A116, A118 or A119, so no request handler reads a wrapped key or an installation ciphertext;
their bodies admit V alone as the second wall. A112 and A113 refuse V with ``42501`` unless the
active key's ``rotation_due_at`` has passed: that is the scheduled rotation's only reason to call
them.

**Locks** (ADR 0016 point 3b). A112, A113 and A117 change what is active and take ``vault_state``
``FOR UPDATE`` first. A115, A116 and A119 store a new wrap or ciphertext and take it ``FOR SHARE``,
then refuse a target that is not the active one (``vault.rotation_in_progress``), so a re-wrap can
never land on a key that an activation has just replaced: the activation waits for the share lock,
and a re-wrap that starts after it commits reads the new active key. A114 and A118 only read and are
``STABLE``, which Postgres does not let take a row lock; the store that follows each row re-checks.

**Paging.** A114 orders by the tuple ``(rank, coalesce(tenant_id, nil uuid), key_version)``, rank 0
for installation keys and 1 for tenant keys, and returns only tuples strictly greater than the
cursor's, so a row the pass skipped as damaged is passed and never re-read. The cursor is all three
NULL (from the start) or all three set. A118's cursor is the secret id.

**Refusals.** Domain refusals are SQLSTATE ``P0001`` with the message set to the M03 error code;
malformed arguments are ``request.validation``. No message, detail or hint carries a wrapped key, a
ciphertext or a nonce. A119 checks the new nonce's length itself, because the column's check would
otherwise refuse it with a detail quoting the whole row, ciphertext included. A112 answers a key id
that was ever used with ``vault.master_key_exists`` rather than the primary key's error.

**Events.** A113 writes ``vault.master_key.activated`` and ``vault.master_key.retired``; A117 writes
``vault.installation_key.rotated``. Each is one ``outbox`` row with ``tenant_id`` NULL, a fixed type
and the payload of contract M03 section 4, ``actor_kind`` ``system`` and ``actor_id`` the class the
body verified (``operator`` or ``vault_service``).

Each definer is written out whole in one plain string so the coverage guard reads its expected
body from this file.
"""

from alembic import op

revision = "0003_rotation_definers"
# The stem 0003 was reserved for this migration; the chain on main had moved on to 0011 by the time
# it landed, so it follows the head rather than its number.
down_revision = "0011_sign_in_provider_check"
branch_labels = None
depends_on = None

OWNER = "oaf_vault_installation"

DEFINERS: tuple[str, ...] = (
    # A112: a new master key, pending. A pending key wraps nothing (every wrap reads active_key_id),
    # so an earlier one left by an abandoned rotation is marked destroyed, never deleted.
    """CREATE FUNCTION m03_vault.register_master_key(p_key_id text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller text;
  active text;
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
  SELECT s.active_key_id INTO active FROM m03_vault.vault_state s WHERE s.id = 1 FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'vault.key_not_found' USING ERRCODE = 'P0001';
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
  INSERT INTO m03_vault.master_keys (key_id, state) VALUES (p_key_id, 'pending');
END
$$""",
    # A113: the pending key becomes the active one. M3 calls it only once the new key is loadable
    # by every process (ADR 0016 point 3). FOR UPDATE on vault_state waits for every wrap holding
    # it FOR SHARE, so no wrap commits under the key this retires after the move.
    """CREATE FUNCTION m03_vault.activate_master_key(p_key_id text, p_rotation_period interval)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller text;
  active text;
  due timestamptz;
  key_state text;
BEGIN
  IF session_user = 'oaf_vault_service' THEN
    caller := 'vault_service';
  ELSIF session_user = 'oaf_app' THEN
    IF COALESCE(oaf.current_credential_is_operator(), false) THEN
      caller := 'operator';
    END IF;
  END IF;
  IF caller IS NULL THEN
    RAISE EXCEPTION 'activate_master_key: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_key_id IS NULL OR p_key_id !~ '^mk-[0-9a-f]{12}$'
     OR p_rotation_period IS NULL OR p_rotation_period <= interval '0' THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT s.active_key_id INTO active FROM m03_vault.vault_state s WHERE s.id = 1 FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'vault.key_not_found' USING ERRCODE = 'P0001';
  END IF;
  IF caller = 'vault_service' THEN
    SELECT k.rotation_due_at INTO due FROM m03_vault.master_keys k WHERE k.key_id = active;
    IF NOT COALESCE(due <= now(), false) THEN
      RAISE EXCEPTION 'activate_master_key: rotation not due' USING ERRCODE = '42501';
    END IF;
  END IF;
  SELECT k.state INTO key_state FROM m03_vault.master_keys k WHERE k.key_id = p_key_id FOR UPDATE;
  IF key_state IS DISTINCT FROM 'pending' THEN
    RAISE EXCEPTION 'vault.key_not_found' USING ERRCODE = 'P0001';
  END IF;
  IF EXISTS (SELECT 1 FROM m03_vault.tenant_keys t WHERE t.master_key_id <> active)
     OR EXISTS (SELECT 1 FROM m03_vault.installation_keys i WHERE i.master_key_id <> active) THEN
    RAISE EXCEPTION 'vault.rotation_in_progress' USING ERRCODE = 'P0001';
  END IF;
  UPDATE m03_vault.master_keys k SET state = 'retired', retired_at = now()
   WHERE k.key_id = active;
  UPDATE m03_vault.master_keys k
     SET state = 'active', activated_at = now(), rotation_due_at = now() + p_rotation_period
   WHERE k.key_id = p_key_id;
  UPDATE m03_vault.vault_state s SET active_key_id = p_key_id WHERE s.id = 1;
  INSERT INTO m03_vault.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
  VALUES (gen_random_uuid(), NULL, 'vault.master_key.activated', 'system', caller,
          jsonb_build_object('key_id', p_key_id));
  INSERT INTO m03_vault.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
  VALUES (gen_random_uuid(), NULL, 'vault.master_key.retired', 'system', caller,
          jsonb_build_object('key_id', active));
  RETURN active;
END
$$""",
    # A114: the next keys still on a master key other than the active one, installation keys
    # first, by the tuple cursor. A row the pass skips as damaged is behind the next cursor, so it
    # is passed rather than returned again forever.
    """CREATE FUNCTION m03_vault.master_rewrap_batch(p_scope text, p_tenant uuid, p_version integer,
                                              p_limit integer)
RETURNS TABLE (scope text, tenant_id uuid, key_version integer, master_key_id text,
               wrapped_dek bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  active text;
  after_rank integer;
BEGIN
  IF session_user <> 'oaf_vault_service' THEN
    RAISE EXCEPTION 'master_rewrap_batch: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_limit IS NULL OR p_limit < 1 OR p_limit > 1000 THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  IF p_scope IS NULL AND p_tenant IS NULL AND p_version IS NULL THEN
    after_rank := NULL;
  ELSIF p_scope IS NULL OR p_tenant IS NULL OR p_version IS NULL THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  ELSIF p_scope = 'installation' THEN
    after_rank := 0;
  ELSIF p_scope = 'tenant' THEN
    after_rank := 1;
  ELSE
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT s.active_key_id INTO active FROM m03_vault.vault_state s WHERE s.id = 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'vault.key_not_found' USING ERRCODE = 'P0001';
  END IF;
  RETURN QUERY
    SELECT r.row_scope, r.row_tenant, r.row_version, r.row_master, r.row_wrapped
      FROM (SELECT 0 AS row_rank, 'installation'::text AS row_scope, NULL::uuid AS row_tenant,
                   i.key_version AS row_version, i.master_key_id AS row_master,
                   i.wrapped_dek AS row_wrapped
              FROM m03_vault.installation_keys i
             WHERE i.master_key_id <> active
            UNION ALL
            SELECT 1, 'tenant'::text, t.tenant_id, t.key_version, t.master_key_id, t.wrapped_dek
              FROM m03_vault.tenant_keys t
             WHERE t.master_key_id <> active) r
     WHERE after_rank IS NULL
        OR (r.row_rank, COALESCE(r.row_tenant, '00000000-0000-0000-0000-000000000000'::uuid),
            r.row_version) > (after_rank, p_tenant, p_version)
     ORDER BY r.row_rank, COALESCE(r.row_tenant, '00000000-0000-0000-0000-000000000000'::uuid),
              r.row_version
     LIMIT p_limit;
END
$$""",
    # A115: one tenant key's new wrap, the one tenant argument (ADR 0014 Amendments item 4). It
    # changes only master_key_id and wrapped_dek of a row that exists and is still on the old key:
    # it cannot create, delete or move a row between tenants. A row already moved or gone is false.
    """CREATE FUNCTION m03_vault.rewrap_tenant_key(p_tenant uuid, p_version integer, p_old_key text,
                                            p_new_key text, p_wrapped bytea)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  active text;
BEGIN
  IF session_user <> 'oaf_vault_service' THEN
    RAISE EXCEPTION 'rewrap_tenant_key: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_tenant IS NULL OR p_version IS NULL
     OR p_old_key IS NULL OR p_old_key !~ '^mk-[0-9a-f]{12}$'
     OR p_new_key IS NULL OR p_new_key !~ '^mk-[0-9a-f]{12}$'
     OR p_wrapped IS NULL OR octet_length(p_wrapped) < 1 OR octet_length(p_wrapped) > 4096 THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT s.active_key_id INTO active FROM m03_vault.vault_state s WHERE s.id = 1 FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'vault.key_not_found' USING ERRCODE = 'P0001';
  END IF;
  IF p_new_key <> active OR p_new_key = p_old_key THEN
    RAISE EXCEPTION 'vault.rotation_in_progress' USING ERRCODE = 'P0001';
  END IF;
  UPDATE m03_vault.tenant_keys t SET master_key_id = p_new_key, wrapped_dek = p_wrapped
   WHERE t.tenant_id = p_tenant AND t.key_version = p_version AND t.master_key_id = p_old_key;
  RETURN FOUND;
END
$$""",
    # A116: as A115, on an installation key version (ADR 0006 A4).
    """CREATE FUNCTION m03_vault.rewrap_installation_key(p_version integer, p_old_key text,
                                                  p_new_key text, p_wrapped bytea)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  active text;
BEGIN
  IF session_user <> 'oaf_vault_service' THEN
    RAISE EXCEPTION 'rewrap_installation_key: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_version IS NULL
     OR p_old_key IS NULL OR p_old_key !~ '^mk-[0-9a-f]{12}$'
     OR p_new_key IS NULL OR p_new_key !~ '^mk-[0-9a-f]{12}$'
     OR p_wrapped IS NULL OR octet_length(p_wrapped) < 1 OR octet_length(p_wrapped) > 4096 THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT s.active_key_id INTO active FROM m03_vault.vault_state s WHERE s.id = 1 FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'vault.key_not_found' USING ERRCODE = 'P0001';
  END IF;
  IF p_new_key <> active OR p_new_key = p_old_key THEN
    RAISE EXCEPTION 'vault.rotation_in_progress' USING ERRCODE = 'P0001';
  END IF;
  UPDATE m03_vault.installation_keys i SET master_key_id = p_new_key, wrapped_dek = p_wrapped
   WHERE i.key_version = p_version AND i.master_key_id = p_old_key;
  RETURN FOUND;
END
$$""",
    # A117: the next installation key version, wrapped under the active master key, becomes the
    # active one. Refused while any secret is still on an older version, so at most two versions
    # are ever in use and the re-encryption pass always has one target.
    """CREATE FUNCTION m03_vault.begin_installation_key_rotation(p_version integer,
                                                          p_wrapped bytea,
                                                          p_master_key text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller text;
  active text;
  active_version integer;
BEGIN
  IF session_user = 'oaf_vault_service' THEN
    caller := 'vault_service';
  ELSIF session_user = 'oaf_app' THEN
    IF COALESCE(oaf.current_credential_is_operator(), false) THEN
      caller := 'operator';
    END IF;
  END IF;
  IF caller IS NULL THEN
    RAISE EXCEPTION 'begin_installation_key_rotation: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_version IS NULL
     OR p_wrapped IS NULL OR octet_length(p_wrapped) < 1 OR octet_length(p_wrapped) > 4096
     OR p_master_key IS NULL OR p_master_key !~ '^mk-[0-9a-f]{12}$' THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT s.active_key_id, s.active_installation_key_version INTO active, active_version
    FROM m03_vault.vault_state s WHERE s.id = 1 FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'vault.key_not_found' USING ERRCODE = 'P0001';
  END IF;
  IF p_version <> active_version + 1 THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  IF p_master_key <> active THEN
    RAISE EXCEPTION 'vault.rotation_in_progress' USING ERRCODE = 'P0001';
  END IF;
  IF EXISTS (SELECT 1 FROM m03_vault.installation_secrets x
              WHERE x.key_version <> active_version) THEN
    RAISE EXCEPTION 'vault.rotation_in_progress' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO m03_vault.installation_keys (key_version, master_key_id, wrapped_dek, encryptions,
                                           state)
  VALUES (p_version, p_master_key, p_wrapped, 0, 'active');
  UPDATE m03_vault.installation_keys i SET state = 'retired', retired_at = now()
   WHERE i.key_version = active_version;
  UPDATE m03_vault.vault_state s SET active_installation_key_version = p_version WHERE s.id = 1;
  INSERT INTO m03_vault.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
  VALUES (gen_random_uuid(), NULL, 'vault.installation_key.rotated', 'system', caller,
          jsonb_build_object('key_version', p_version));
END
$$""",
    # A118: the next installation secrets not on the active version, by id after the cursor, each
    # with its own key's wrap and the active version's, so M3 can open and re-seal it.
    """CREATE FUNCTION m03_vault.installation_reencrypt_batch(p_cursor uuid, p_limit integer)
RETURNS TABLE (secret_id uuid, key_version integer, nonce bytea, ciphertext bytea,
               row_master_key_id text, row_wrapped_dek bytea, active_version integer,
               active_master_key_id text, active_wrapped_dek bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target_version integer;
  target_master text;
  target_wrapped bytea;
BEGIN
  IF session_user <> 'oaf_vault_service' THEN
    RAISE EXCEPTION 'installation_reencrypt_batch: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_limit IS NULL OR p_limit < 1 OR p_limit > 1000 THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT s.active_installation_key_version INTO target_version
    FROM m03_vault.vault_state s WHERE s.id = 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'vault.key_not_found' USING ERRCODE = 'P0001';
  END IF;
  SELECT i.master_key_id, i.wrapped_dek INTO target_master, target_wrapped
    FROM m03_vault.installation_keys i WHERE i.key_version = target_version;
  RETURN QUERY
    SELECT x.id, x.key_version, x.nonce, x.ciphertext, k.master_key_id, k.wrapped_dek,
           target_version, target_master, target_wrapped
      FROM m03_vault.installation_secrets x
      JOIN m03_vault.installation_keys k ON k.key_version = x.key_version
     WHERE x.key_version <> target_version
       AND (p_cursor IS NULL OR x.id > p_cursor)
     ORDER BY x.id
     LIMIT p_limit;
END
$$""",
    # A119: one installation secret re-sealed under the active version. Every encryption uses a
    # fresh nonce, so matching the old version and the old nonce means a value written since the
    # batch read is never overwritten with the stale one.
    """CREATE FUNCTION m03_vault.reencrypt_installation_secret(p_id uuid, p_old_version integer,
                                                        p_old_nonce bytea,
                                                        p_new_version integer,
                                                        p_new_nonce bytea, p_ciphertext bytea)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  active_version integer;
BEGIN
  IF session_user <> 'oaf_vault_service' THEN
    RAISE EXCEPTION 'reencrypt_installation_secret: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_id IS NULL OR p_old_version IS NULL OR p_old_nonce IS NULL OR p_new_version IS NULL
     OR p_new_nonce IS NULL OR octet_length(p_new_nonce) <> 12
     OR p_ciphertext IS NULL OR octet_length(p_ciphertext) < 1 THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT s.active_installation_key_version INTO active_version
    FROM m03_vault.vault_state s WHERE s.id = 1 FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'vault.key_not_found' USING ERRCODE = 'P0001';
  END IF;
  IF p_new_version <> active_version THEN
    RAISE EXCEPTION 'vault.rotation_in_progress' USING ERRCODE = 'P0001';
  END IF;
  UPDATE m03_vault.installation_secrets x
     SET key_version = p_new_version, nonce = p_new_nonce, ciphertext = p_ciphertext
   WHERE x.id = p_id AND x.key_version = p_old_version AND x.nonce = p_old_nonce;
  IF NOT FOUND THEN
    RETURN false;
  END IF;
  UPDATE m03_vault.installation_keys i SET encryptions = i.encryptions + 1
   WHERE i.key_version = p_new_version;
  RETURN true;
END
$$""",
)

SIGNATURES = (
    "m03_vault.register_master_key(text)",
    "m03_vault.activate_master_key(text, interval)",
    "m03_vault.master_rewrap_batch(text, uuid, integer, integer)",
    "m03_vault.rewrap_tenant_key(uuid, integer, text, text, bytea)",
    "m03_vault.rewrap_installation_key(integer, text, text, bytea)",
    "m03_vault.begin_installation_key_rotation(integer, bytea, text)",
    "m03_vault.installation_reencrypt_batch(uuid, integer)",
    "m03_vault.reencrypt_installation_secret(uuid, integer, bytea, integer, bytea, bytea)",
)

# Who may run what (README list A rows 112-119). oaf_app runs only the three an operator route
# calls; the passes that read or store a wrapped key or a ciphertext are oaf_vault_service's alone.
GRANTS = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    "GRANT EXECUTE ON FUNCTION m03_vault.register_master_key(text) TO oaf_app, oaf_vault_service",
    "GRANT EXECUTE ON FUNCTION m03_vault.activate_master_key(text, interval) "
    "TO oaf_app, oaf_vault_service",
    "GRANT EXECUTE ON FUNCTION m03_vault.begin_installation_key_rotation(integer, bytea, text) "
    "TO oaf_app, oaf_vault_service",
    "GRANT EXECUTE ON FUNCTION m03_vault.master_rewrap_batch(text, uuid, integer, integer) "
    "TO oaf_vault_service",
    "GRANT EXECUTE ON FUNCTION m03_vault.rewrap_tenant_key(uuid, integer, text, text, bytea) "
    "TO oaf_vault_service",
    "GRANT EXECUTE ON FUNCTION m03_vault.rewrap_installation_key(integer, text, text, bytea) "
    "TO oaf_vault_service",
    "GRANT EXECUTE ON FUNCTION m03_vault.installation_reencrypt_batch(uuid, integer) "
    "TO oaf_vault_service",
    "GRANT EXECUTE ON FUNCTION "
    "m03_vault.reencrypt_installation_secret(uuid, integer, bytea, integer, bytea, bytea) "
    "TO oaf_vault_service",
)

# The momentary grant (oaf-api#21), as in 0002: oaf_owner takes SET on the owner role for the
# ownership change alone and gives it back, with CREATE on the schema for the same moment.
OWNERS = (
    f"GRANT {OWNER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA m03_vault TO {OWNER}",
    *(f"ALTER FUNCTION {sig} OWNER TO {OWNER}" for sig in SIGNATURES),
    f"REVOKE CREATE ON SCHEMA m03_vault FROM {OWNER}",
    f"REVOKE {OWNER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*DEFINERS, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
