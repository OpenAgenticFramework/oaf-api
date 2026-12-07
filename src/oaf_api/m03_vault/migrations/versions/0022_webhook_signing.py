# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A91: an inbound webhook's signing secret, read by handle for ``verify_webhook_signature``
(contract M03 section 2, *Webhook signing secrets*; ruling R24; oaf-api#429).

An inbound webhook's signature is checked before any job or credential exists, so no tenant wall can
admit the read. **A91** ``m03_vault.read_webhook_signing_secret(uuid, uuid, uuid)`` (tenant,
secret, endpoint) returns the one ciphertext with the wrap of its tenant-key version, and only when
that secret is the named tenant's, its ``purpose`` is ``webhook_signing`` and its ``bound_ref`` is
that endpoint id; anything else returns
no row, which M3 answers ``vault.secret_not_found``. It reads **M3's own tables only**: M11's
``oaf.resolve_webhook_endpoint`` has already found the endpoint and handed ``oaf-triggers`` the
handle, and no M3 definer reads an M11 table.

* **Who.** Owned by ``oaf_vault_webhook`` (``NOLOGIN BYPASSRLS``), executable by ``oaf_app`` only,
  and refuses any ``session_user`` but ``oaf_app`` (``42501``). Only the internal listener's
  ``verify_webhook_signature`` calls it, and that operation admits service ``triggers`` alone.
* **The access record is written by the read itself.** Every answered check is a secret read, and
  the contract audits it with service ``oaf-triggers`` and reason ``webhook_signature``. With no
  credential there is no tenant scope in which ``oaf_app`` could write ``secret_access_log``, so the
  definer writes the row (and ``last_used_at``) in the statement that returns the ciphertext: no
  read can happen without its record. That is why it is ``VOLATILE`` and why its owner holds
  ``INSERT`` on ``secret_access_log`` and ``UPDATE (last_used_at)`` on ``secrets`` beside the
  contract's ``SELECT`` on ``secrets`` and ``tenant_keys`` (a ruling of oaf-api#429). It holds no
  privilege on any other module's table.
* **The tenant is an optional argument** (oaf-api#429), against the contract's ``(uuid, uuid)``.
  When given, a handle of any other tenant matches nothing (and writes no access record). When
  NULL, the handle bound to the endpoint is the match: oaf-triggers sends none, because A79 never
  answers a tenant. It only narrows the match; with no credential there is no tenant to derive.
* **Two secrets may share a ``bound_ref``** (oaf-triggers#17's rotation: new, commit, retire),
  so the match is on the handle and checks the endpoint; nothing here is unique per endpoint.

The definer is written out whole in one plain string so the coverage guard reads its expected body
from this file. No message, detail or hint carries a key or a ciphertext.
"""

from alembic import op

revision = "0022_webhook_signing"
down_revision = "0021_link_key_definer"
branch_labels = None
depends_on = None

READ_WEBHOOK_SIGNING_SECRET = "m03_vault.read_webhook_signing_secret(uuid,uuid,uuid)"

DEFINER = """CREATE FUNCTION m03_vault.read_webhook_signing_secret(
  p_tenant uuid, p_secret uuid, p_endpoint uuid)
RETURNS TABLE (tenant_id uuid, key_version integer, nonce bytea, ciphertext bytea,
               master_key_id text, wrapped_dek bytea)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  found_tenant uuid;
  matches integer;
BEGIN
  IF session_user <> 'oaf_app' THEN
    RAISE EXCEPTION 'read_webhook_signing_secret: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_secret IS NULL OR p_endpoint IS NULL THEN
    RETURN;
  END IF;
  SELECT count(*), min(s.tenant_id::text)::uuid INTO matches, found_tenant
    FROM m03_vault.secrets s
   WHERE (p_tenant IS NULL OR s.tenant_id = p_tenant) AND s.id = p_secret
     AND s.purpose = 'webhook_signing' AND s.bound_ref = p_endpoint::text;
  IF matches <> 1 THEN
    RETURN;
  END IF;
  INSERT INTO m03_vault.secret_access_log (tenant_id, secret_id, service_identity, reason)
  VALUES (found_tenant, p_secret, 'oaf-triggers', 'webhook_signature');
  UPDATE m03_vault.secrets s SET last_used_at = now()
   WHERE s.tenant_id = found_tenant AND s.id = p_secret;
  RETURN QUERY
    SELECT s.tenant_id, s.key_version, s.nonce, s.ciphertext, k.master_key_id, k.wrapped_dek
      FROM m03_vault.secrets s
      JOIN m03_vault.tenant_keys k ON k.tenant_id = s.tenant_id AND k.key_version = s.key_version
     WHERE s.tenant_id = found_tenant AND s.id = p_secret;
END
$$"""

GRANTS = (
    "GRANT USAGE ON SCHEMA m03_vault TO oaf_vault_webhook",
    "GRANT SELECT, UPDATE (last_used_at) ON m03_vault.secrets TO oaf_vault_webhook",
    "GRANT SELECT ON m03_vault.tenant_keys TO oaf_vault_webhook",
    "GRANT INSERT ON m03_vault.secret_access_log TO oaf_vault_webhook",
)

# Created by its owner, as 0017 created A99 and A103, with CREATE on the schema lent for it.
WEBHOOK_OWNER = (
    "GRANT oaf_vault_webhook TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA m03_vault TO oaf_vault_webhook",
    "SET ROLE oaf_vault_webhook",
    DEFINER,
    f"REVOKE EXECUTE ON FUNCTION {READ_WEBHOOK_SIGNING_SECRET} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {READ_WEBHOOK_SIGNING_SECRET} TO oaf_app",
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA m03_vault FROM oaf_vault_webhook",
    "REVOKE oaf_vault_webhook FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*GRANTS, *WEBHOOK_OWNER):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
