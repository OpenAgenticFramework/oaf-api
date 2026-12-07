# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3 tenant-key rotation: A158-A160 (contract M03 section 2, ``rotate_tenant_key``; oaf-api#348).

A tenant rotation is not a master rotation pointed at a tenant. A master rotation re-*wraps* data
keys and never touches a ciphertext (A114-A116). A tenant rotation mints a new tenant data key, so
every secret of that tenant is re-*encrypted* under it, and the old version is deleted once nothing
references it. The version move itself is the tenant's own statement under its credential (insert
the next ``tenant_keys`` row, move ``tenant_key_state``), as ``create_tenant_key`` already does;
these three definers are the rest:

* **A158** ``tenant_reencrypt_batch``: the next secrets of the caller's tenant off its current key
  version, each with its own key's wrap and the current one's, so M3 can open and re-seal it.
* **A159** ``reencrypt_tenant_secret``: one secret's new ciphertext, stored only while its version
  and nonce are still the old ones.
* **A160** ``delete_tenant_key_version``: one old version deleted, refused while any secret still
  references it.

They mirror the installation pair A118/A119 statement for statement (the cursor, the batch bound,
the old-version-and-nonce match, the counted encryption, the lock taken before the store) with one
difference, and it is the reason this is not a copy: **the tenant is never an argument.** Every
body reads it from ``oaf.current_tenant()`` and refuses ``42501`` when there is none.
``rotate_tenant_key`` is called under the tenant's own ``session``, ``api_key`` or ``job``
credential (contract M03, section 2's table), all through ``oaf_app``; a re-encrypt under
``oaf_vault_service`` would need the tenant passed in, because ``secrets`` is keyed
``(tenant_id, id)``, and ADR 0014 *Amendments* item 4 admits exactly one tenant argument on that
login (A115's).

**Owner and grants.** Owned by ``oaf_owner``, which does not bypass row-level security, and
every table here is ``FORCE``d: each statement in these bodies is held to the same ``tenant_wall``
as ``oaf_app``'s own statements, so none of them is a crossing of the wall. The bodies filter on the
derived tenant as well, so the wall and the body would each have to fail for another tenant's row
to be reached. ``EXECUTE`` is revoked from ``PUBLIC`` and granted to ``oaf_app`` alone; each body
also refuses any ``session_user`` but ``oaf_app`` as the second wall (the cluster administrator,
who bypasses ``EXECUTE``, included).

**Locks** (contract M03, *Same-tenant writes during tenant-key rotation*). Every write that
encrypts under a tenant key reads ``tenant_key_state`` ``FOR SHARE``. A159 takes it ``FOR SHARE``
and refuses a target that is not the current version (``vault.rotation_in_progress``). A160 takes
it ``FOR UPDATE``, so it waits for every write in flight, and then counts the secrets still on the
version under that lock; the ``ON DELETE RESTRICT`` foreign key is the backstop. A158 only reads
and is ``STABLE``; the store that follows each row re-checks.

**Refusals.** Domain refusals are SQLSTATE ``P0001`` with the message set to the M03 error code;
malformed arguments are ``request.validation``. No message, detail or hint carries a wrapped key, a
ciphertext or a nonce. A159 checks the new nonce's length itself, because the column's check would
otherwise refuse it with a detail quoting the whole row, ciphertext included. A160's refusal names
only which condition failed: ``current`` (the version is the tenant's current one) or ``secrets``
(a secret still references it).

Each definer is written out whole in one plain string so the coverage guard reads its expected
body from this file.
"""

from alembic import op

revision = "0015_tenant_key_rotation"
# The m03_vault head on origin/main when this was cut is 0013_master_key_check (walked by
# down_revision; the chain is not in numeric order). 0014 is oaf-api#119's
# 0014_installation_rotation_version, announced off 0013 and not merged yet: whichever of the two
# lands second moves its down_revision onto the other.
down_revision = "0013_master_key_check"
branch_labels = None
depends_on = None

DEFINERS: tuple[str, ...] = (
    # A158: the next secrets of the caller's tenant not on its current key version, by id after the
    # cursor, each with its own key's wrap and the current version's, so M3 can open and re-seal
    # it. Every purpose is returned: a provider key is re-encrypted like any other secret.
    """CREATE FUNCTION m03_vault.tenant_reencrypt_batch(p_cursor uuid, p_limit integer)
RETURNS TABLE (secret_id uuid, key_version integer, nonce bytea, ciphertext bytea,
               row_master_key_id text, row_wrapped_dek bytea, current_version integer,
               current_master_key_id text, current_wrapped_dek bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  tenant uuid;
  target_version integer;
  target_master text;
  target_wrapped bytea;
BEGIN
  IF session_user <> 'oaf_app' THEN
    RAISE EXCEPTION 'tenant_reencrypt_batch: caller not admitted' USING ERRCODE = '42501';
  END IF;
  tenant := oaf.current_tenant();
  IF tenant IS NULL THEN
    RAISE EXCEPTION 'tenant_reencrypt_batch: no tenant in scope' USING ERRCODE = '42501';
  END IF;
  IF p_limit IS NULL OR p_limit < 1 OR p_limit > 1000 THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT s.current_key_version INTO target_version
    FROM m03_vault.tenant_key_state s WHERE s.tenant_id = tenant;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'vault.tenant_key_pending' USING ERRCODE = 'P0001';
  END IF;
  SELECT k.master_key_id, k.wrapped_dek INTO target_master, target_wrapped
    FROM m03_vault.tenant_keys k WHERE k.tenant_id = tenant AND k.key_version = target_version;
  RETURN QUERY
    SELECT x.id, x.key_version, x.nonce, x.ciphertext, k.master_key_id, k.wrapped_dek,
           target_version, target_master, target_wrapped
      FROM m03_vault.secrets x
      JOIN m03_vault.tenant_keys k ON k.tenant_id = x.tenant_id AND k.key_version = x.key_version
     WHERE x.tenant_id = tenant
       AND x.key_version <> target_version
       AND (p_cursor IS NULL OR x.id > p_cursor)
     ORDER BY x.id
     LIMIT p_limit;
END
$$""",
    # A159: one secret of the caller's tenant re-sealed under its current key version. Every
    # encryption uses a fresh nonce, so matching the old version and the old nonce means a value
    # written since the batch read is never overwritten with the stale one.
    """CREATE FUNCTION m03_vault.reencrypt_tenant_secret(p_id uuid, p_old_version integer,
                                                  p_old_nonce bytea, p_new_version integer,
                                                  p_new_nonce bytea, p_ciphertext bytea)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  tenant uuid;
  current_version integer;
BEGIN
  IF session_user <> 'oaf_app' THEN
    RAISE EXCEPTION 'reencrypt_tenant_secret: caller not admitted' USING ERRCODE = '42501';
  END IF;
  tenant := oaf.current_tenant();
  IF tenant IS NULL THEN
    RAISE EXCEPTION 'reencrypt_tenant_secret: no tenant in scope' USING ERRCODE = '42501';
  END IF;
  IF p_id IS NULL OR p_old_version IS NULL OR p_old_nonce IS NULL OR p_new_version IS NULL
     OR p_old_version = p_new_version
     OR p_new_nonce IS NULL OR octet_length(p_new_nonce) <> 12
     OR p_ciphertext IS NULL OR octet_length(p_ciphertext) < 1 THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT s.current_key_version INTO current_version
    FROM m03_vault.tenant_key_state s WHERE s.tenant_id = tenant FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'vault.tenant_key_pending' USING ERRCODE = 'P0001';
  END IF;
  IF p_new_version <> current_version THEN
    RAISE EXCEPTION 'vault.rotation_in_progress' USING ERRCODE = 'P0001';
  END IF;
  UPDATE m03_vault.secrets x
     SET key_version = p_new_version, nonce = p_new_nonce, ciphertext = p_ciphertext
   WHERE x.tenant_id = tenant AND x.id = p_id
     AND x.key_version = p_old_version AND x.nonce = p_old_nonce;
  IF NOT FOUND THEN
    RETURN false;
  END IF;
  UPDATE m03_vault.tenant_keys k SET encryptions = k.encryptions + 1
   WHERE k.tenant_id = tenant AND k.key_version = p_new_version;
  RETURN true;
END
$$""",
    # A160: one old key version of the caller's tenant deleted, once nothing references it.
    # tenant_key_state FOR UPDATE waits for every write holding it FOR SHARE, so the count below
    # cannot miss a write in flight; after the version move no write uses the old version.
    """CREATE FUNCTION m03_vault.delete_tenant_key_version(p_version integer)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  tenant uuid;
  current_version integer;
BEGIN
  IF session_user <> 'oaf_app' THEN
    RAISE EXCEPTION 'delete_tenant_key_version: caller not admitted' USING ERRCODE = '42501';
  END IF;
  tenant := oaf.current_tenant();
  IF tenant IS NULL THEN
    RAISE EXCEPTION 'delete_tenant_key_version: no tenant in scope' USING ERRCODE = '42501';
  END IF;
  IF p_version IS NULL THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT s.current_key_version INTO current_version
    FROM m03_vault.tenant_key_state s WHERE s.tenant_id = tenant FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'vault.tenant_key_pending' USING ERRCODE = 'P0001';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM m03_vault.tenant_keys k
                  WHERE k.tenant_id = tenant AND k.key_version = p_version) THEN
    RAISE EXCEPTION 'vault.key_not_found' USING ERRCODE = 'P0001';
  END IF;
  IF p_version = current_version THEN
    RAISE EXCEPTION 'vault.destroy_condition_not_met' USING ERRCODE = 'P0001',
      DETAIL = 'current';
  END IF;
  IF EXISTS (SELECT 1 FROM m03_vault.secrets x
              WHERE x.tenant_id = tenant AND x.key_version = p_version) THEN
    RAISE EXCEPTION 'vault.destroy_condition_not_met' USING ERRCODE = 'P0001',
      DETAIL = 'secrets';
  END IF;
  DELETE FROM m03_vault.tenant_keys k WHERE k.tenant_id = tenant AND k.key_version = p_version;
END
$$""",
)

SIGNATURES = (
    "m03_vault.tenant_reencrypt_batch(uuid, integer)",
    "m03_vault.reencrypt_tenant_secret(uuid, integer, bytea, integer, bytea, bytea)",
    "m03_vault.delete_tenant_key_version(integer)",
)

# Who may run what (README list A rows 158-160): oaf_app, under the tenant's own credential.
GRANTS = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    *(f"GRANT EXECUTE ON FUNCTION {sig} TO oaf_app" for sig in SIGNATURES),
)


def upgrade() -> None:
    for statement in (*DEFINERS, *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
