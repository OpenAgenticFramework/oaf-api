# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3 vault reads: A125 and A126 (contract M03 section 2, *Vault reads*; ruled 2026-11-02,
oaf-api#118).

``vault_health``, the ``MasterKeyInfo`` that ``confirm_backup`` and ``create_initial_master_key``
return, and ``getVaultStatus`` need each master key's state, and ``vault_health`` needs the count of
sign-up keys still pending. No login can read ``master_keys``, ``oaf.lifecycle_ops`` or
``oaf.tenant_links``, so two ``STABLE`` definers answer them, and nothing else:

* **A125** ``master_key_status(text)``: one row per master key, five columns (``key_id``, ``state``,
  ``created_at``, ``backup_confirmed_at``, ``retired_at``), never key material. Owned by
  ``oaf_vault_installation``, whose ``SELECT`` on ``master_keys`` (``0002_installation_writes``)
  already covers it, so its grants are unchanged. The argument is a setup token hash or NULL, for
  class S exactly as A111 checks it.
* **A126** ``pending_signup_key_count(interval)``: one integer, never a tenant or lifecycle id.
  Owned by ``oaf_vault_job_owner``, whose ``SELECT`` on ``oaf.lifecycle_ops`` and
  ``oaf.tenant_links`` (``0004_signup_keys``, A108) already covers the columns it reads. It reads
  no ``oaf.jobs`` row, so the T17 rule that every statement of that owner's bodies touching
  ``oaf.jobs`` names the job kind is not engaged. ``EXECUTE`` on A46 for its operator check is
  granted in M1's chain (``0007_job_owner_operator_check``), for the same guard reason as A111's
  owner.

Callers are checked first, as in ``0002_installation_writes`` and nested the same way: V is
``session_user = 'oaf_vault_service'``; O is ``session_user = 'oaf_app'`` with
``oaf.current_credential_is_operator()``; S (A125 only) is ``session_user = 'oaf_app'`` with
``oaf.check_setup_token(<hash>)``, asked only when a hash is presented (A33 is late-bound,
created by M17's setup migration). Anything else is SQLSTATE ``42501``.
"""

from alembic import op

revision = "0005_vault_reads"
# The m03_vault chain on main: 0001_vault -> 0004_signup_keys -> 0002_installation_writes. 0003 is
# oaf-api#117's; whichever lands after this moves its down_revision onto this one.
down_revision = "0002_installation_writes"
branch_labels = None
depends_on = None

DEFINERS: tuple[str, ...] = (
    # A125: every master key's state, for vault_health (V), getVaultStatus and the MasterKeyInfo
    # the operator operations return (O), and M17's setup step under its token (S).
    """CREATE FUNCTION m03_vault.master_key_status(p_setup_token_hash text)
RETURNS TABLE (key_id text, state text, created_at timestamptz,
               backup_confirmed_at timestamptz, retired_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  admitted boolean := false;
BEGIN
  IF session_user = 'oaf_vault_service' THEN
    admitted := true;
  ELSIF session_user = 'oaf_app' THEN
    IF COALESCE(oaf.current_credential_is_operator(), false) THEN
      admitted := true;
    ELSIF p_setup_token_hash IS NOT NULL THEN
      admitted := COALESCE(oaf.check_setup_token(p_setup_token_hash), false);
    END IF;
  END IF;
  IF NOT admitted THEN
    RAISE EXCEPTION 'master_key_status: caller not admitted' USING ERRCODE = '42501';
  END IF;
  RETURN QUERY
    SELECT k.key_id, k.state, k.created_at, k.backup_confirmed_at, k.retired_at
      FROM m03_vault.master_keys k
     ORDER BY k.created_at, k.key_id;
END
$$""",
    # A126: how many sign-up keys are still pending past the interval, tenants deleted within the
    # grace excluded (their job is cancelled, T16, T17). A count only.
    """CREATE FUNCTION m03_vault.pending_signup_key_count(p_older_than interval)
RETURNS integer
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  admitted boolean := false;
  pending integer;
BEGIN
  IF session_user = 'oaf_vault_service' THEN
    admitted := true;
  ELSIF session_user = 'oaf_app' THEN
    admitted := COALESCE(oaf.current_credential_is_operator(), false);
  END IF;
  IF NOT admitted THEN
    RAISE EXCEPTION 'pending_signup_key_count: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_older_than IS NULL OR p_older_than <= interval '0' THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT count(*)::integer INTO pending
    FROM oaf.lifecycle_ops o
   WHERE o.op = 'create' AND o."by" = 'signup' AND o.key_state = 'pending_key'
     AND o.created_at < now() - p_older_than
     AND NOT EXISTS (SELECT 1 FROM oaf.tenant_links l
                      WHERE l.tenant_id = o.target_tenant_id AND l.state = 'deleted');
  RETURN pending;
END
$$""",
)

SIGNATURES = (
    "m03_vault.master_key_status(text)",
    "m03_vault.pending_signup_key_count(interval)",
)

GRANTS = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    "GRANT EXECUTE ON FUNCTION m03_vault.master_key_status(text) TO oaf_app, oaf_vault_service",
    "GRANT EXECUTE ON FUNCTION m03_vault.pending_signup_key_count(interval) "
    "TO oaf_app, oaf_vault_service",
)

# The momentary grant (oaf-api#21): oaf_owner holds ADMIN OPTION on both owner roles, takes SET for
# the ownership change alone and gives it back, with CREATE on the schema for the same moment.
OWNERS = (
    "GRANT oaf_vault_installation, oaf_vault_job_owner TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA m03_vault TO oaf_vault_installation, oaf_vault_job_owner",
    "ALTER FUNCTION m03_vault.master_key_status(text) OWNER TO oaf_vault_installation",
    "ALTER FUNCTION m03_vault.pending_signup_key_count(interval) OWNER TO oaf_vault_job_owner",
    "REVOKE CREATE ON SCHEMA m03_vault FROM oaf_vault_installation, oaf_vault_job_owner",
    "REVOKE oaf_vault_installation, oaf_vault_job_owner FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*DEFINERS, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
