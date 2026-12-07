# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3 phase 3: minted run credentials and the installation root key (contract M03 section 1
``minted_tokens``, section 2 ``mint_for_run`` and ``Signing``; oaf-api#40).

* ``minted_tokens``: one row per token ``mint_for_run`` handed to a run, ``(tenant_id, id)``. The
  token itself is **encrypted under the tenant key** (AES-GCM, AAD ``oaf/minted-token/v1 \\0
  tenant \\0 record \\0 version``), so revocation at run end can present it (M03 OQ 5, the phase 1
  ruling: keep it encrypted). ``key_version`` references ``tenant_keys`` ``ON DELETE RESTRICT``,
  so a tenant-key version goes only once every minted record on it has been re-encrypted or
  deleted; the tenant-key rotation re-encrypts them. ``expires_at`` is at most one hour after
  ``issued_at``, by a ``CHECK``, whatever the code computed.
* **Its wall** admits ``session``, ``api_key``, ``run`` and ``job`` and nothing else, the clause
  ``file_keys`` has: ``run`` because the run mints and ends its own tokens, ``job`` because a
  scheduled ``rotate_tenant_key`` re-encrypts them (section 1, *Tables that admit job
  credentials*). Neither ``delegation`` (which sees no tenant key since oaf-api#126, so it could
  neither seal nor open a record) nor ``file_link`` nor any kind added later.
* ``minting_closed``: run end's mark, one row per run whose minting ``revoke_minted_for_run``
  closed, written and read under the run's advisory lock so a mint racing run end is refused
  (oaf-api#461 round 1). Same wall; ``oaf_app`` may only read and insert it.
* **The two destructions follow the new table**, as 0017 did for ``file_keys``: A72
  (``oaf.destroy_tenant_keys_for``, a buyer's deletion) and ``m03_vault.purge_tenant_rows`` (the
  grace-end purge) delete the minted records before the key versions they reference, each replaced
  in place by its own owner, which is granted what that ``DELETE`` needs and nothing more.

**The installation root key** (P3S-1, ruling 5 of the phase 3 plan): an Ed25519 key used only
inside M3, stored as an installation secret of purpose ``installation_root_key`` (section 1's
``installation_secrets.purpose`` list), so the installation-key and master-key rotations carry it
like every other installation secret. Two definers in the authority schema, where M3's other
installation readers are and where ``oaf_notify`` -- the login M3's installation code runs under
-- already has ``USAGE``:

* ``oaf.installation_root_key()``: the root's row with its installation key's wrap, so M3's code
  can open it. ``STABLE``; refuses any ``session_user`` but ``oaf_notify``.
* ``oaf.create_installation_root_key(integer, bytea, bytea)``: the root's first and only row, made
  on first use by M3's code with a fresh key. The name and purpose are the body's, never the
  caller's; the row id is derived from the nonce as A36 derives it, so the associated data binds
  the row before it exists; the key version must be the active installation key's
  (``vault.rotation_in_progress`` otherwise). A partial unique index makes a second root impossible
  whoever writes it: a racing second call inserts nothing and answers ``NULL``, and the caller
  reads the root that won.

Both are owned by ``oaf_owner`` (A36's owner, which owns the installation tables), ``EXECUTE``
revoked from ``PUBLIC`` and granted to ``oaf_notify`` alone. No message, detail or hint carries a
nonce, a ciphertext or a key. Each definer is written out whole in one plain string so the
coverage guard reads its expected body from this file.
"""

from alembic import op

revision = "0023_minted_tokens"
down_revision = "0022_webhook_signing"
branch_labels = None
depends_on = None

#: The wall's clause as written (``file_keys``' own); the guard pins its Postgres 16 deparse.
MINTED_CLAUSE = (
    "tenant_id = (SELECT oaf.current_tenant()) AND (SELECT oaf.current_credential_kind()) "
    "IN ('session','api_key','run','job')"
)

TABLE = """
    CREATE TABLE m03_vault.minted_tokens (
        tenant_id uuid NOT NULL,
        id uuid NOT NULL,
        run_id uuid NOT NULL,
        connection_id text NOT NULL CHECK (length(connection_id) BETWEEN 1 AND 200),
        secret_id uuid NOT NULL,
        kind text NOT NULL CHECK (length(kind) BETWEEN 1 AND 100),
        key_version integer NOT NULL,
        nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
        ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) > 16),
        issued_at timestamptz NOT NULL,
        expires_at timestamptz NOT NULL,
        revoked_at timestamptz,
        PRIMARY KEY (tenant_id, id),
        CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '1 hour'),
        FOREIGN KEY (tenant_id, key_version)
            REFERENCES m03_vault.tenant_keys (tenant_id, key_version) ON DELETE RESTRICT
    )
    """

# Run end's mark (oaf-api#461 round 1): the run's minting is closed, written under the run's lock
# by ``revoke_minted_for_run`` and read under it by every mint's insert, so a mint racing run end
# is refused rather than leaving a live record behind.
CLOSED = """
    CREATE TABLE m03_vault.minting_closed (
        tenant_id uuid NOT NULL,
        run_id uuid NOT NULL,
        closed_at timestamptz NOT NULL,
        PRIMARY KEY (tenant_id, run_id)
    )
    """

WALL = (
    "ALTER TABLE m03_vault.minted_tokens ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE m03_vault.minted_tokens FORCE ROW LEVEL SECURITY",
    f"CREATE POLICY tenant_wall ON m03_vault.minted_tokens "
    f"USING ({MINTED_CLAUSE}) WITH CHECK ({MINTED_CLAUSE})",
    # Run end revokes a run's records; the rotation looks for the ones still on an old version.
    "CREATE INDEX minted_tokens_run_idx ON m03_vault.minted_tokens (tenant_id, run_id)",
    "CREATE INDEX minted_tokens_version_idx ON m03_vault.minted_tokens (tenant_id, key_version)",
    "ALTER TABLE m03_vault.minting_closed ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE m03_vault.minting_closed FORCE ROW LEVEL SECURITY",
    f"CREATE POLICY tenant_wall ON m03_vault.minting_closed "
    f"USING ({MINTED_CLAUSE}) WITH CHECK ({MINTED_CLAUSE})",
    # At most one installation root, whoever writes it (A36 included).
    "CREATE UNIQUE INDEX installation_secrets_one_root ON m03_vault.installation_secrets "
    "(purpose) WHERE purpose = 'installation_root_key'",
)

GRANTS = (
    # The API under the caller's credential: mint (insert), revoke (revoked_at), the rotation's
    # re-encryption of the three columns that change, and a tenant's own key destruction.
    "GRANT SELECT, INSERT, DELETE ON m03_vault.minted_tokens TO oaf_app",
    "GRANT UPDATE (revoked_at, key_version, nonce, ciphertext) ON m03_vault.minted_tokens "
    "TO oaf_app",
    # Run end's mark: written once, read by every mint; never updated, never deleted by the API.
    "GRANT SELECT, INSERT ON m03_vault.minting_closed TO oaf_app",
    # The two destructions' owners: what their DELETE ... WHERE tenant_id needs.
    "GRANT SELECT (tenant_id), DELETE ON m03_vault.minted_tokens TO oaf_vault_lifecycle",
    "GRANT SELECT, DELETE ON m03_vault.minted_tokens TO oaf_purge",
    "GRANT SELECT, DELETE ON m03_vault.minting_closed TO oaf_purge",
)

INSTALLATION_ROOT_KEY = "oaf.installation_root_key()"
CREATE_INSTALLATION_ROOT_KEY = "oaf.create_installation_root_key(integer, bytea, bytea)"

ROOT_DEFINERS = (
    # The installation root's row, with its installation key's wrap, for M3's code to open.
    """CREATE FUNCTION oaf.installation_root_key()
RETURNS TABLE (secret_id uuid, key_version integer, nonce bytea, ciphertext bytea,
               master_key_id text, wrapped_dek bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF session_user <> 'oaf_notify' THEN
    RAISE EXCEPTION 'installation_root_key: caller not admitted' USING ERRCODE = '42501';
  END IF;
  RETURN QUERY
    SELECT s.id, s.key_version, s.nonce, s.ciphertext, k.master_key_id, k.wrapped_dek
      FROM m03_vault.installation_secrets s
      JOIN m03_vault.installation_keys k ON k.key_version = s.key_version
     WHERE s.purpose = 'installation_root_key';
END
$$""",
    # The root's one row, on first use. NULL when another call made it first.
    """CREATE FUNCTION oaf.create_installation_root_key(p_key_version integer, p_nonce bytea,
                                                 p_ciphertext bytea) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  active integer;
  new_id uuid;
BEGIN
  IF session_user <> 'oaf_notify' THEN
    RAISE EXCEPTION 'create_installation_root_key: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_key_version IS NULL OR p_nonce IS NULL OR octet_length(p_nonce) <> 12
     OR p_ciphertext IS NULL OR octet_length(p_ciphertext) < 17 THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT s.active_installation_key_version INTO active
    FROM m03_vault.vault_state s WHERE s.id = 1 FOR SHARE;
  IF active IS NULL THEN
    RAISE EXCEPTION 'vault.unavailable' USING ERRCODE = 'P0001';
  END IF;
  IF p_key_version <> active THEN
    RAISE EXCEPTION 'vault.rotation_in_progress' USING ERRCODE = 'P0001';
  END IF;
  new_id := substr(encode(sha256(p_nonce), 'hex'), 1, 32)::uuid;
  INSERT INTO m03_vault.installation_secrets (id, name, purpose, key_version, nonce, ciphertext)
  VALUES (new_id, 'installation root key', 'installation_root_key', p_key_version, p_nonce,
          p_ciphertext)
  ON CONFLICT (purpose) WHERE purpose = 'installation_root_key' DO NOTHING;
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;
  UPDATE m03_vault.installation_keys SET encryptions = encryptions + 1
   WHERE key_version = p_key_version;
  RETURN new_id;
END
$$""",
)

ROOT_GRANTS = (
    *(
        f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC"
        for sig in (INSTALLATION_ROOT_KEY, CREATE_INSTALLATION_ROOT_KEY)
    ),
    f"GRANT EXECUTE ON FUNCTION {INSTALLATION_ROOT_KEY}, {CREATE_INSTALLATION_ROOT_KEY} "
    "TO oaf_notify",
)

# A72, replaced in place by its owner: the minted records and file keys go before the key versions.
DESTROY_FOR = """CREATE OR REPLACE FUNCTION oaf.destroy_tenant_keys_for(p_lifecycle uuid)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
BEGIN
  SELECT o.target_tenant_id INTO target
    FROM oaf.lifecycle_ops o
   WHERE o.id = p_lifecycle AND o.op = 'delete' AND o.txid = pg_current_xact_id();
  IF target IS NULL OR target IS NOT DISTINCT FROM oaf.current_tenant() THEN
    RAISE EXCEPTION 'vault.lifecycle_row_invalid' USING ERRCODE = 'P0001';
  END IF;
  DELETE FROM m03_vault.secrets WHERE tenant_id = target;
  DELETE FROM m03_vault.file_keys WHERE tenant_id = target;
  DELETE FROM m03_vault.minted_tokens WHERE tenant_id = target;
  DELETE FROM m03_vault.tenant_key_state WHERE tenant_id = target;
  DELETE FROM m03_vault.tenant_keys WHERE tenant_id = target;
  RETURN target;
END
$$"""

# The grace-end purge, replaced in place by its owner, with the same order.
PURGE = """CREATE OR REPLACE FUNCTION m03_vault.purge_tenant_rows(p_tenant uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'purge_tenant_rows: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m03_vault.secrets s WHERE s.tenant_id = p_tenant;
  DELETE FROM m03_vault.file_keys f WHERE f.tenant_id = p_tenant;
  DELETE FROM m03_vault.minted_tokens m WHERE m.tenant_id = p_tenant;
  DELETE FROM m03_vault.minting_closed c WHERE c.tenant_id = p_tenant;
  DELETE FROM m03_vault.secret_access_log l WHERE l.tenant_id = p_tenant;
  DELETE FROM m03_vault.outbox o WHERE o.tenant_id = p_tenant;
  DELETE FROM m03_vault.tenant_key_state k WHERE k.tenant_id = p_tenant;
  DELETE FROM m03_vault.tenant_keys k WHERE k.tenant_id = p_tenant;
END
$$"""

# The two replacements, each made by the function's own owner (0017's shape).
REPLACEMENTS = (
    "GRANT oaf_vault_lifecycle TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_vault_lifecycle",
    "SET ROLE oaf_vault_lifecycle",
    DESTROY_FOR,
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_vault_lifecycle",
    "REVOKE oaf_vault_lifecycle FROM oaf_owner",
    "GRANT oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA m03_vault TO oaf_purge",
    "SET ROLE oaf_purge",
    PURGE,
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA m03_vault FROM oaf_purge",
    "REVOKE oaf_purge FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (TABLE, CLOSED, *WALL, *GRANTS, *ROOT_DEFINERS, *ROOT_GRANTS, *REPLACEMENTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
