# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3 phase 2: file keys, A99 and A103 (contract M03 section 1 ``file_keys``, section 2
``FileKeys``; oaf-api#28). This revision is M3's phase 2 landing (``PHASE_HEADS``): every phase 2
object of this module is created here or after it.

* ``file_keys``: one row per M18 file, ``(tenant_id, file_id)``. The file's 32-byte data key is
  wrapped under the tenant key (AES-GCM, AAD ``oaf/file-key/v1 \\0 tenant \\0 file \\0 version``);
  ``key_version`` references ``tenant_keys`` ``ON DELETE RESTRICT`` (ADR 0010 point 2), so a tenant
  key version can only go once every file key on it has been re-wrapped or deleted.
* **Its wall** admits ``session``, ``api_key``, ``run`` and ``job`` (``job`` for M18's sweeps, ADR
  0006 A2) and **not** ``file_link``: a link's credential reaches its one file only through the two
  definers below. Written as a positive list, so ``approval_link`` and any kind added later are
  refused until somebody names them. **Nor ``delegation``**, which section 2's ``FileKeys.*`` row
  lists: since oaf-api#126 a delegation sees none of ``tenant_keys`` and ``tenant_key_state``, so a
  file key could be neither wrapped nor opened under one, and admitting it here would only turn a
  refusal into a misleading ``vault.tenant_key_pending``. Refused at the kind, the vault's answer
  is ``auth.credential_kind_not_accepted``, and the wall agrees with it.
* **A99** ``m03_vault.file_key_for_link()``: the wrapped key of the one file
  ``oaf.current_file_link()`` names, with the wrap of its tenant-key version, in the credential's
  tenant. No argument: the file comes from the credential, never from the caller.
* **A103** ``m03_vault.create_file_key_for_link(integer, bytea, bytea)``: under a ``PUT`` link, the
  key of that one file, refused if it already has one. The contract writes it with no argument,
  which cannot work: the data key is generated and wrapped in M3's code (only M3 holds the master
  key), so the wrapped key has to reach the definer. It takes exactly that -- the tenant-key
  version the key was wrapped under, the nonce and the wrapped key -- and still takes the file
  from the credential. The version must be the tenant's newest, which is its current one: a
  rotation inserts the next version and makes it current in one transaction, and the owner holds
  no grant on ``tenant_key_state`` (list A bounds it to ``file_keys`` and ``tenant_keys``).
* Both are owned by ``oaf_vault_link`` (``NOLOGIN BYPASSRLS``; ``SELECT`` on ``file_keys`` and
  ``tenant_keys``, ``INSERT`` on ``file_keys``, nothing else), executable by ``oaf_app`` only, and
  refuse any ``session_user`` but ``oaf_app``.

**The two destructions follow the new table.** ``oaf.destroy_tenant_keys_for`` (A72, a buyer's
deletion) and ``m03_vault.purge_tenant_rows`` (the grace-end purge) delete a tenant's key versions;
with ``file_keys`` restricting them, both would now fail for any tenant with a file. Each is
replaced in place, by its own owner, with the file keys deleted before the key versions, and its
owner is granted what that ``DELETE`` needs on the new table.

Refusals are SQLSTATE ``P0001`` with the M03 code as the message; no message, detail or hint
carries a wrapped key or a nonce. Each definer is written out whole in one plain string so the
coverage guard reads its expected body from this file.
"""

from alembic import op

revision = "0017_file_keys"
down_revision = "0016_installation_key_holders"
branch_labels = None
depends_on = None

#: The wall's clause as written; the guard pins the Postgres 16 deparse (``FILE_KEY_WALL``).
FILE_KEY_CLAUSE = (
    "tenant_id = (SELECT oaf.current_tenant()) AND (SELECT oaf.current_credential_kind()) "
    "IN ('session','api_key','run','job')"
)

TABLE = """
    CREATE TABLE m03_vault.file_keys (
        tenant_id uuid NOT NULL,
        file_id uuid NOT NULL,
        key_version integer NOT NULL,
        nonce bytea NOT NULL,
        wrapped_key bytea NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, file_id),
        FOREIGN KEY (tenant_id, key_version)
            REFERENCES m03_vault.tenant_keys (tenant_id, key_version) ON DELETE RESTRICT
    )
    """

WALL = (
    "ALTER TABLE m03_vault.file_keys ENABLE ROW LEVEL SECURITY",
    "ALTER TABLE m03_vault.file_keys FORCE ROW LEVEL SECURITY",
    f"CREATE POLICY tenant_wall ON m03_vault.file_keys "
    f"USING ({FILE_KEY_CLAUSE}) WITH CHECK ({FILE_KEY_CLAUSE})",
    # The rotation's re-wrap pass looks for the keys still on an old version.
    "CREATE INDEX file_keys_version_idx ON m03_vault.file_keys (tenant_id, key_version)",
)

LINK_DEFINERS = (
    # A99. The one row the credential names; another file is simply not there.
    """CREATE FUNCTION m03_vault.file_key_for_link()
RETURNS TABLE (file_id uuid, key_version integer, nonce bytea, wrapped_key bytea,
               master_key_id text, wrapped_dek bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  tenant uuid;
  link_file uuid;
BEGIN
  IF session_user <> 'oaf_app' THEN
    RAISE EXCEPTION 'file_key_for_link: caller not admitted' USING ERRCODE = '42501';
  END IF;
  tenant := oaf.current_tenant();
  SELECT l.file_id INTO link_file FROM oaf.current_file_link() l;
  IF tenant IS NULL OR link_file IS NULL THEN
    RAISE EXCEPTION 'file_key_for_link: no file link in scope' USING ERRCODE = '42501';
  END IF;
  RETURN QUERY
    SELECT f.file_id, f.key_version, f.nonce, f.wrapped_key, k.master_key_id, k.wrapped_dek
      FROM m03_vault.file_keys f
      JOIN m03_vault.tenant_keys k ON k.tenant_id = f.tenant_id AND k.key_version = f.key_version
     WHERE f.tenant_id = tenant AND f.file_id = link_file;
END
$$""",
    # A103. A PUT link's one file, once; the wrapped key is M3's, the file is the credential's.
    """CREATE FUNCTION m03_vault.create_file_key_for_link(p_key_version integer, p_nonce bytea,
                                                   p_wrapped_key bytea)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  tenant uuid;
  link_file uuid;
  link_method text;
  newest integer;
BEGIN
  IF session_user <> 'oaf_app' THEN
    RAISE EXCEPTION 'create_file_key_for_link: caller not admitted' USING ERRCODE = '42501';
  END IF;
  tenant := oaf.current_tenant();
  SELECT l.file_id, l.method INTO link_file, link_method FROM oaf.current_file_link() l;
  IF tenant IS NULL OR link_file IS NULL OR link_method IS DISTINCT FROM 'PUT' THEN
    RAISE EXCEPTION 'create_file_key_for_link: no upload link in scope' USING ERRCODE = '42501';
  END IF;
  IF p_key_version IS NULL OR p_nonce IS NULL OR octet_length(p_nonce) <> 12
     OR p_wrapped_key IS NULL OR octet_length(p_wrapped_key) <> 48 THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT max(k.key_version) INTO newest FROM m03_vault.tenant_keys k WHERE k.tenant_id = tenant;
  IF newest IS NULL THEN
    RAISE EXCEPTION 'vault.tenant_key_pending' USING ERRCODE = 'P0001';
  END IF;
  IF p_key_version <> newest THEN
    RAISE EXCEPTION 'vault.rotation_in_progress' USING ERRCODE = 'P0001';
  END IF;
  BEGIN
    INSERT INTO m03_vault.file_keys (tenant_id, file_id, key_version, nonce, wrapped_key)
    VALUES (tenant, link_file, p_key_version, p_nonce, p_wrapped_key);
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'vault.file_key_exists' USING ERRCODE = 'P0001';
  END;
  RETURN link_file;
END
$$""",
)

# A72, replaced in place by its owner: the file keys go before the key versions they reference.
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
  DELETE FROM m03_vault.secret_access_log l WHERE l.tenant_id = p_tenant;
  DELETE FROM m03_vault.outbox o WHERE o.tenant_id = p_tenant;
  DELETE FROM m03_vault.tenant_key_state k WHERE k.tenant_id = p_tenant;
  DELETE FROM m03_vault.tenant_keys k WHERE k.tenant_id = p_tenant;
END
$$"""

FILE_KEY_FOR_LINK = "m03_vault.file_key_for_link()"
CREATE_FOR_LINK = "m03_vault.create_file_key_for_link(integer, bytea, bytea)"

GRANTS = (
    # The API under the caller's credential: create, unwrap, list and delete through the wall,
    # and the rotation's re-wrap of the two columns that change.
    "GRANT SELECT, INSERT, DELETE ON m03_vault.file_keys TO oaf_app",
    "GRANT UPDATE (key_version, nonce, wrapped_key) ON m03_vault.file_keys TO oaf_app",
    # The two destructions' owners: what their DELETE ... WHERE tenant_id needs.
    "GRANT SELECT (tenant_id), DELETE ON m03_vault.file_keys TO oaf_vault_lifecycle",
    "GRANT SELECT, DELETE ON m03_vault.file_keys TO oaf_purge",
    # A99 and A103's owner: list A's grants and nothing else. Its EXECUTE on the two scope readers
    # its bodies call, and USAGE on their schema, are granted by the chains that own them
    # (oaf/0021_vault_link_grants, m01_identity/0027_vault_link_file_link), which run first.
    "GRANT USAGE ON SCHEMA m03_vault TO oaf_vault_link",
    "GRANT SELECT, INSERT ON m03_vault.file_keys TO oaf_vault_link",
    "GRANT SELECT ON m03_vault.tenant_keys TO oaf_vault_link",
)

# A99 and A103 are created by their owner, so the owner and the grantor of their EXECUTE are the
# same on a fresh install and on an upgrade; CREATE on the schema is lent for those statements.
LINK_OWNER = (
    "GRANT oaf_vault_link TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA m03_vault TO oaf_vault_link",
    "SET ROLE oaf_vault_link",
    *LINK_DEFINERS,
    *(
        f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC"
        for sig in (FILE_KEY_FOR_LINK, CREATE_FOR_LINK)
    ),
    f"GRANT EXECUTE ON FUNCTION {FILE_KEY_FOR_LINK}, {CREATE_FOR_LINK} TO oaf_app",
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA m03_vault FROM oaf_vault_link",
    "REVOKE oaf_vault_link FROM oaf_owner",
)

# The two replacements, each made by the function's own owner (0007's shape).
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
    for statement in (TABLE, *WALL, *GRANTS, *LINK_OWNER, *REPLACEMENTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
