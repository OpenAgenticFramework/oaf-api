# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A142, the sign-in provider secret check (oaf-api#226).

``oaf.is_sign_in_provider_secret(uuid, text)`` answers one question and returns one boolean: is
this handle an ``installation_secrets`` row whose purpose is ``sign_in_provider`` and which was
stored **for this provider**? (contract M03 section 1, *Database functions*; ruled 2026-11-03
(security check)). M1's A134 ``oaf.write_sign_in_provider`` is its only caller, and checks a handle
through it instead of reading this module's table (R24-R38).

**Bound to the provider by the stored name.** ``configureSignInProvider`` stores each client secret
under the name ``sign_in_provider_<kind>`` (``routes_operator``), so a handle stored for Google
names a row called ``sign_in_provider_google``. Purpose alone would let A134 record Google's
client secret as the OIDC provider's: same purpose, wrong provider, and ``oaf-auth`` would send one
provider's secret to another provider's token endpoint. The provider is an argument rather than
something A142 reports back, because answering with the row's name would tell the caller something
about a secret it did not already name.

**Owner: the installation-secret reader**, ``oaf_installation_secret_reader``, which owns
``oaf.read_installation_secret(uuid)`` -- the contract's words are "same owner as
``oaf.read_installation_secret(uuid)``, whose ``SELECT`` on ``installation_secrets`` covers it".
That role is ``NOLOGIN NOBYPASSRLS`` and holds ``SELECT`` on the two installation tables and
nothing else in this schema (``0001_vault``). For A142 it gains exactly what the contract gives it:
``EXECUTE`` on ``oaf.current_credential_is_operator()`` (A46, granted in M1's chain by
M1's ``0018_sign_in_provider``, because M1 creates A46), and the ``USAGE`` on the authority
schema without which that ``EXECUTE`` is dead letter (``oaf/0015_sign_in_check_usage``).

**Its body refuses 42501 unless ``session_user = 'oaf_app'`` and the credential in scope is the
operator's.** That is the contract's text, and it is a second wall behind the ``EXECUTE`` grant: the
grant says *which owner* may ask (A134's), the body says *which session* may be asking (the API
process, under an operator credential, which is only the operator route reaching it through A134).
``COALESCE`` on A46: ``IF NOT NULL`` is neither branch, so a NULL from a future A46 would otherwise
fail open.

**True exactly when a row with that id has purpose ``sign_in_provider`` and the name
``sign_in_provider_<p_provider>``**; false for any other purpose, a row stored for another
provider, an unknown id, a NULL handle and a NULL provider (``s.id = NULL`` and ``s.name = NULL``
are never true and ``EXISTS`` is never NULL). It returns no other column and never a value. A
wrong-purpose handle, a wrong-provider handle and an unknown one answer the same ``false``, so
A134 refuses all of them the same way and its caller learns nothing about which secrets exist.

**It lives in the ``oaf`` schema, and the contract spells it ``m03_vault.``.** The contract's
other sentence on it decides the schema: A134 is created by M1's chain, and a module's SQL names
only its own schema and allowlisted ``oaf`` definers (rules 4; ADR 0010 point 2; ``oaf-lint`` and
the guard's module-edge check). A134's body calling ``m03_vault.is_sign_in_provider_secret`` is
refused by both. Calling an ``oaf`` definer whose semantic owner is M3 is the one cross-module edge
both allow, which is the shape ``oaf.read_installation_secret`` (same owner) and
``oaf.destroy_tenant_keys_for`` (moved here by ``0007`` for this exact reason) already have. It is
also why ``oaf_auth_settings_writer`` needs no ``USAGE`` on this module's schema: the guard reports
an ``EXECUTE`` held in a schema the grantee cannot enter, and that role holds none here.

``STABLE``: it reads one row and writes none. ``EXECUTE`` is revoked from ``PUBLIC`` and granted
to ``oaf_auth_settings_writer`` alone -- not to ``oaf_app``, which reaches the answer only through
A134.

The definer is one plain string literal, because the guard reads its expected body from this
file's own text.
"""

from alembic import op

from oaf_api.db.guard.manifest import SECRET_READER, SETTINGS_WRITER

revision = "0011_sign_in_provider_check"
down_revision = "0010_no_delegation_walls"
branch_labels = None
depends_on = None

SIGNATURE = "oaf.is_sign_in_provider_secret(uuid,text)"

DEFINER = """CREATE FUNCTION oaf.is_sign_in_provider_secret(p_secret uuid, p_provider text)
RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF session_user <> 'oaf_app' OR NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'is_sign_in_provider_secret: operator route only' USING ERRCODE = '42501';
  END IF;
  RETURN EXISTS (
    SELECT 1 FROM m03_vault.installation_secrets s
     WHERE s.id = p_secret AND s.purpose = 'sign_in_provider'
       AND s.name = 'sign_in_provider_' || p_provider
  );
END
$$"""

# The momentary grant (oaf-api#21), as ``0001_vault`` hands this owner its two functions:
# ``oaf_owner`` takes SET on the owner for the creation alone and gives it back, with CREATE on the
# authority schema for the same moment. Creating the function as its owner makes the owner and the
# grantor of its ``EXECUTE`` the same on a fresh install and on an upgrade.
STATEMENTS = (
    f"GRANT {SECRET_READER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {SECRET_READER}",
    f"SET ROLE {SECRET_READER}",
    DEFINER,
    f"REVOKE EXECUTE ON FUNCTION {SIGNATURE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO {SETTINGS_WRITER}",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {SECRET_READER}",
    f"REVOKE {SECRET_READER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
