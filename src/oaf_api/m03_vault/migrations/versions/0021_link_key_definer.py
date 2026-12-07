# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A168: an upload's key read and count under a ``PUT`` link, and M3's key tables shut to every link
(oaf-api#405).

``0019_no_file_link_walls`` left one residual on purpose. An upload through a link makes its file's
key under the link (contract M18 section 3 (a)), and M3's code ran three statements as ``oaf_app``
under it before calling A103: ``tenant_key_state`` ``FOR SHARE``, the current version's wrapped data
key from ``tenant_keys``, and the encryption count on that row. So the two tables kept a
``tenant_read`` (``FOR SELECT``) and a ``link_update`` (``FOR UPDATE``) policy admitting a ``PUT``
link: every key version's wrapped data key of the tenant, and the counter.

**A168** ``m03_vault.current_key_for_link(integer)`` does those statements instead, and this
revision drops the four policies, so the walls (which already refuse every link) are all that is
left and a link reads no row of either table directly.

* **Who.** Owned by ``oaf_vault_link``, A99 and A103's owner, which bypasses the wall; executable by
  ``oaf_app`` only; refuses any ``session_user`` but ``oaf_app`` (``42501``). The tenant and the
  link come from ``oaf.current_tenant()`` and ``oaf.current_file_link()``, never an argument, and
  anything but a live ``PUT`` link is ``42501`` (``current_file_link`` answers only an unrevoked,
  unexpired ``file_link`` credential). A link whose file already has a key is refused
  ``vault.file_key_exists``: the key is read for A103, which makes that file's key once.
* **What.** One argument, the count. ``0`` is the read, inside the write's own transaction:
  ``tenant_key_state`` ``FOR SHARE`` (so a rotation's version move waits for the write, contract
  M03 *Same-tenant writes*), then the current version's row, unlocked. A count of 1 to 1000 (M3's
  reservation block, ``ENCRYPTION_BLOCK``) is the counter, called in a transaction of its own as
  ``_count_encryption`` always was, so a failed write can only over-count, never under-count: it
  adds the count to the current version's ``encryptions`` and returns the total. It does **not**
  lock ``tenant_key_state``: the write's transaction holds that lock while this one runs, and a
  version move queued behind it would queue this one too, a wait the database cannot see because
  the write is waiting on this process, not on a lock. Both return ``(key_version, master_key_id,
  wrapped_dek, encryptions)`` of that one row; any other count is ``request.validation``, and no
  key is ``vault.tenant_key_pending``.
* **Grants.** ``oaf_vault_link`` gains ``UPDATE (encryptions)`` on ``tenant_keys`` (the count),
  ``SELECT`` on ``tenant_key_state``, and ``UPDATE (tenant_id)`` on it, because Postgres asks for
  ``UPDATE`` on at least one column before a ``FOR SHARE`` and the body updates nothing there. The
  key column, never the version: ``(tenant_id, current_key_version)`` references ``tenant_keys``,
  so even that grant could not point a tenant at a version it does not have.

Refusals are SQLSTATE ``P0001`` with the M03 code as the message; no message, detail or hint carries
a wrapped key. The definer is written out whole in one plain string so the coverage guard reads its
expected body from this file.
"""

from alembic import op

revision = "0021_link_key_definer"
down_revision = "0020_files_maintenance_login"
branch_labels = None
depends_on = None

CURRENT_KEY_FOR_LINK = "m03_vault.current_key_for_link(integer)"

# A168. The read (count 0) under the write's own transaction, or the count in one of its own.
DEFINER = """CREATE FUNCTION m03_vault.current_key_for_link(p_count integer)
RETURNS TABLE (key_version integer, master_key_id text, wrapped_dek bytea, encryptions bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  tenant uuid;
  link_file uuid;
  link_method text;
  current_version integer;
BEGIN
  IF session_user <> 'oaf_app' THEN
    RAISE EXCEPTION 'current_key_for_link: caller not admitted' USING ERRCODE = '42501';
  END IF;
  tenant := oaf.current_tenant();
  SELECT l.file_id, l.method INTO link_file, link_method FROM oaf.current_file_link() l;
  IF tenant IS NULL OR link_file IS NULL OR link_method IS DISTINCT FROM 'PUT' THEN
    RAISE EXCEPTION 'current_key_for_link: no upload link in scope' USING ERRCODE = '42501';
  END IF;
  IF p_count IS NULL OR p_count < 0 OR p_count > 1000 THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  IF EXISTS (SELECT 1 FROM m03_vault.file_keys f
              WHERE f.tenant_id = tenant AND f.file_id = link_file) THEN
    RAISE EXCEPTION 'vault.file_key_exists' USING ERRCODE = 'P0001';
  END IF;
  IF p_count = 0 THEN
    SELECT s.current_key_version INTO current_version
      FROM m03_vault.tenant_key_state s WHERE s.tenant_id = tenant FOR SHARE;
    IF current_version IS NULL THEN
      RAISE EXCEPTION 'vault.tenant_key_pending' USING ERRCODE = 'P0001';
    END IF;
    RETURN QUERY
      SELECT k.key_version, k.master_key_id, k.wrapped_dek, k.encryptions
        FROM m03_vault.tenant_keys k
       WHERE k.tenant_id = tenant AND k.key_version = current_version;
  ELSE
    SELECT s.current_key_version INTO current_version
      FROM m03_vault.tenant_key_state s WHERE s.tenant_id = tenant;
    IF current_version IS NULL THEN
      RAISE EXCEPTION 'vault.tenant_key_pending' USING ERRCODE = 'P0001';
    END IF;
    RETURN QUERY
      UPDATE m03_vault.tenant_keys k SET encryptions = k.encryptions + p_count
       WHERE k.tenant_id = tenant AND k.key_version = current_version
      RETURNING k.key_version, k.master_key_id, k.wrapped_dek, k.encryptions;
  END IF;
END
$$"""

GRANTS = (
    # A168's owner: the count, and what the key state's read and FOR SHARE ask.
    "GRANT UPDATE (encryptions) ON m03_vault.tenant_keys TO oaf_vault_link",
    "GRANT SELECT, UPDATE (tenant_id) ON m03_vault.tenant_key_state TO oaf_vault_link",
)

# Created by its owner, as 0017 created A99 and A103, with CREATE on the schema lent for it.
LINK_OWNER = (
    "GRANT oaf_vault_link TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA m03_vault TO oaf_vault_link",
    "SET ROLE oaf_vault_link",
    DEFINER,
    f"REVOKE EXECUTE ON FUNCTION {CURRENT_KEY_FOR_LINK} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {CURRENT_KEY_FOR_LINK} TO oaf_app",
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA m03_vault FROM oaf_vault_link",
    "REVOKE oaf_vault_link FROM oaf_owner",
)

# The residual of 0019: both tables keep their wall (which refuses every link) and nothing else.
DROPS = tuple(
    f"DROP POLICY {policy} ON m03_vault.{table}"
    for table in ("tenant_keys", "tenant_key_state")
    for policy in ("tenant_read", "link_update")
)


def upgrade() -> None:
    for statement in (*GRANTS, *LINK_OWNER, *DROPS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
