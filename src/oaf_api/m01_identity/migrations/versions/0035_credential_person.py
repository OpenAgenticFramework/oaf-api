# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A170 ``oaf.current_credential_person()``: who is behind the credential (oaf-orchestrator#61).

M9's creator rule compared credential subjects, and an API key's subject at the boundary is the key
itself, so a person could create a pending action with their own key and answer it from their
session. M9 needs the person behind a credential, and no operation open to it named one: the key's
creator lives in ``api_keys.created_by``, this module's own table. Contract M01 *Amendments
(2026-11-17, oaf-orchestrator#61)*.

* A live ``session`` answers its user (``oaf.current_subject()``).
* A live ``api_key`` answers the user in ``api_keys.created_by``, **only while that user is a member
  of the key's tenant**. A buyer's first key is minted by the publisher's transaction and records no
  creator, and its successors inherit none (A22, A94), so both answer NULL; so does a key whose
  creator has since left the tenant, or whose ``created_by`` is not a user id at all.
* Every other kind, and no live credential, answers NULL.

**No argument, so no oracle.** The body reads the credential only through the four context readers,
``oaf.current_credential_kind()``, ``oaf.current_subject()``, ``oaf.current_tenant()`` and
``oaf.current_credential_id()``, each of which matches the transaction's own hash *and* tenant
against one live row. Nothing a caller passes names a key, a user or a tenant.

**The owner is ``oaf_key_revoker``** (A130's), not a new role. It already reads the key's tenant,
id and revocation on ``api_keys`` and the membership columns, and already executes the four readers
(``oaf/0012``, ``oaf/0013``); the one privilege it gains is ``SELECT (created_by)`` on ``api_keys``.
It is ``NOBYPASSRLS``, so ``tenant_wall`` still confines its read of ``api_keys`` to the caller's
tenant. A new role would add a roster entry, a phase advance and an upgrade path for installs
already past phase 2, to hold three column grants this role already holds.

Executable by ``oaf_app`` only: M9's listeners create and answer pending actions as that login.

The body is one plain string literal, not an f-string: the coverage guard reads a definer's expected
body by walking this file's string constants, and an f-string is invisible to it. The ``EXECUTE``
grants sit inside the ``SET ROLE`` block, for the reason 0013 gives.
"""

from alembic import op

SCHEMA = "m01_identity"
KEY_REVOKER = "oaf_key_revoker"

revision = "0035_credential_person"
down_revision = "0034_alert_event_jobs"
branch_labels = None
depends_on = None

SIGNATURE = "oaf.current_credential_person()"

# A170. ``created_by`` holds the boundary id ``create_api_key`` wrote (``usr_`` and 32 hex digits);
# anything else is not a user and answers NULL rather than raising. The membership read is the
# key's own tenant, which is the caller's: ``oaf.current_tenant()``.
A170 = """CREATE FUNCTION oaf.current_credential_person() RETURNS uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_kind text;
  caller_tenant uuid;
  key_creator text;
  creator uuid;
BEGIN
  caller_kind := oaf.current_credential_kind();
  IF caller_kind = 'session' THEN
    RETURN oaf.current_subject();
  END IF;
  IF caller_kind IS DISTINCT FROM 'api_key' THEN
    RETURN NULL;
  END IF;
  caller_tenant := oaf.current_tenant();
  IF caller_tenant IS NULL THEN
    RETURN NULL;
  END IF;
  SELECT k.created_by INTO key_creator
    FROM m01_identity.api_keys k
   WHERE k.tenant_id = caller_tenant
     AND k.id = oaf.current_credential_id()
     AND k.revoked_at IS NULL;
  IF key_creator IS NULL OR key_creator !~ '^usr_[0-9a-f]{32}$' THEN
    RETURN NULL;
  END IF;
  creator := substr(key_creator, 5)::uuid;
  IF NOT EXISTS (SELECT 1 FROM oaf.memberships m
                  WHERE m.user_id = creator AND m.tenant_id = caller_tenant) THEN
    RETURN NULL;
  END IF;
  RETURN creator;
END
$$"""

AS_KEY_REVOKER = (
    f"GRANT SELECT (created_by) ON {SCHEMA}.api_keys TO {KEY_REVOKER}",
    f"GRANT {KEY_REVOKER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {KEY_REVOKER}",
    f"SET ROLE {KEY_REVOKER}",
    A170,
    f"REVOKE EXECUTE ON FUNCTION {SIGNATURE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO oaf_app",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {KEY_REVOKER}",
    f"REVOKE {KEY_REVOKER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in AS_KEY_REVOKER:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
