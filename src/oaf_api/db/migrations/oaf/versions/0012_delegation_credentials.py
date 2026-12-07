# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The installation delegation's lifetime, and the lookup A70 records its credential by (#138).

Coordinator rulings on oaf-api#138, 2026-11-04 (S1 and S3):

* **S3.** ``oaf.mint_delegation(text, uuid)`` mints a delegation that lives **15 minutes**, as M02
  (open question 7, the delegation lifetime) and A70 say. It minted one hour, so a delegation
  could be used for three quarters of an hour after the expiry its metadata row and the publisher's
  response stated. Nothing else in the body changes.
* **S1.** A70 records, on the delegation's metadata row, the credential that row describes
  (``oaf.credentials.credential_id``), so ``oaf.current_delegation_actions()`` can answer for the
  presented credential and no other. A70's owner holds no grant on ``oaf.credentials`` (coordinator
  ruling Q1 on oaf-api#126), so it asks this lookup, owned by the minting role that already reads
  that table, for exactly one row: the delegation **this transaction** minted from the caller's own
  credential, for the installation or grant named, live. It answers the credential id, its buyer
  and its expiry, and nothing for any other row, so A70 records the credential's own expiry rather
  than one the caller states.

"This transaction" is ``created_at = now()``: the column defaults to the transaction's start, the
minting definers never set it, and the row is not visible to any other transaction until this one
commits. The caller also has to present the hash of the value it minted, which only the minting
process holds.

``oaf_owner`` acts as ``oaf_minting`` for these statements alone (the baseline's momentary grant),
as ``0003_tenant_bound_values`` does, and gives the membership and the schema privilege back at
once. The lookup is a new function in a role whose default privileges were never narrowed, so its
``EXECUTE`` is taken from ``PUBLIC`` in the same step. The guard reads both bodies from this file.

Also, in this chain so the guard after it sees the grantees its pins list: ``SELECT`` on
``oaf.credential_grants`` for the minting role (the lookup matches the installation or grant on the
grant row, so a credential minted for one cannot be recorded as the other), and ``EXECUTE`` on
``oaf.current_credential_id()`` for the tenancy owner, which ``oaf.current_delegation_actions()``
calls (M02's ``0016_delegation_credentials``).
"""

from alembic import op

revision = "0012_delegation_credentials"
down_revision = "0011_session_refresh_family"
branch_labels = None
depends_on = None

DEFINERS = (
    # The buyer comes from the installation row, which must belong to the caller's derived
    # publisher tenant; the publisher is the caller's derived tenant, and the row's subject the
    # caller's own subject. It lives 15 minutes (M02 OQ 7; coordinator ruling S3 on oaf-api#138).
    """CREATE OR REPLACE FUNCTION oaf.mint_delegation(p_hash text, p_installation uuid) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  publisher uuid;
  publisher_subject uuid;
  buyer uuid;
BEGIN
  IF p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$' OR p_installation IS NULL THEN
    RAISE EXCEPTION 'mint_delegation: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT c.tenant_id, c.subject_id INTO publisher, publisher_subject
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind IN ('session', 'api_key');
  IF publisher IS NULL THEN
    RAISE EXCEPTION 'mint_delegation: no publisher credential' USING ERRCODE = '42501';
  END IF;
  SELECT i.tenant_id INTO buyer
    FROM oaf.installations i
   WHERE i.installation_id = p_installation AND i.publisher_tenant_id = publisher;
  IF buyer IS NULL THEN
    RAISE EXCEPTION 'mint_delegation: not an installation of this publisher'
      USING ERRCODE = '42501';
  END IF;
  BEGIN
    INSERT INTO oaf.credentials (hash, tenant_id, kind, acting_tenant_id, subject_id, expires_at)
    VALUES (p_hash, buyer, 'delegation', publisher, publisher_subject,
            now() + interval '15 minutes');
    INSERT INTO oaf.credential_grants (credential_hash, installation_id)
    VALUES (p_hash, p_installation);
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'mint_delegation: that credential already exists' USING ERRCODE = '23505';
  END;
  RETURN buyer;
END
$$""",
    # The delegation this transaction minted from the caller's own credential, for exactly the
    # installation or the grant named: its credential id, buyer and expiry, or no row. Executable
    # by the tenancy owner alone, for A70 (coordinator ruling S1 on oaf-api#138).
    """CREATE FUNCTION oaf.minted_delegation(p_hash text, p_installation uuid, p_grant uuid)
RETURNS TABLE (credential_id uuid, buyer_id uuid, expires_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  publisher uuid;
BEGIN
  IF p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$'
     OR (p_installation IS NULL) = (p_grant IS NULL) THEN
    RAISE EXCEPTION 'minted_delegation: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT c.tenant_id INTO publisher
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind IN ('session', 'api_key');
  IF publisher IS NULL THEN
    RETURN;
  END IF;
  RETURN QUERY
    SELECT d.credential_id, d.tenant_id, d.expires_at
      FROM oaf.credentials d
      JOIN oaf.credential_grants g ON g.credential_hash = d.hash
     WHERE d.hash = p_hash
       AND d.kind = 'delegation'
       AND d.acting_tenant_id = publisher
       AND NOT d.revoked
       AND d.expires_at > now()
       AND d.created_at = now()
       AND g.installation_id IS NOT DISTINCT FROM p_installation
       AND g.support_grant_id IS NOT DISTINCT FROM p_grant;
END
$$""",
)

LOOKUP = "oaf.minted_delegation(text, uuid, uuid)"

STATEMENTS = (
    "GRANT SELECT ON oaf.credential_grants TO oaf_minting",
    "GRANT EXECUTE ON FUNCTION oaf.current_credential_id() TO oaf_tenancy",
    "GRANT oaf_minting TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_minting",
    "SET ROLE oaf_minting",
    *DEFINERS,
    f"REVOKE EXECUTE ON FUNCTION {LOOKUP} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {LOOKUP} TO oaf_tenancy",
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_minting",
    "REVOKE oaf_minting FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
