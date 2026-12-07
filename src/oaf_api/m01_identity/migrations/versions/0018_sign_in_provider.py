# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A134, the sign-in provider writer, and A142's owner's ``EXECUTE`` on A46 (oaf-api#226).

**A134** ``oaf.write_sign_in_provider(p_provider text, p_client_id text, p_issuer text,
p_secret_handle uuid)`` records one sign-in provider's configuration beside the handle of its client
secret, which is an M3 installation secret and never a value this module holds (contract M01
section 2, A134; ruled 2026-11-03 (run-ahead) and (security check)). Same owner
(``oaf_auth_settings_writer``), grant and operator refusal as A133. It reads no table of M3's:
it asks M3's A142 ``oaf.is_sign_in_provider_secret(uuid, text)`` whether the handle is a
``sign_in_provider`` installation secret stored for ``p_provider``, and that is the only thing it
knows about the secret.

**Refusals, in the order the body checks them:**

* not the operator: ``42501``, which the route reads as ``auth.operator_required``. Checked here as
  well as in the route, for the reason A133 gives: the definer is the thing that writes, so it
  refuses whatever reached it. ``COALESCE`` on A46 because ``IF NOT NULL`` takes neither branch.
* an argument the contract refuses: ``22023`` (``request.validation``) -- a NULL or unknown
  ``p_provider``, a NULL or blank ``p_client_id``, a missing ``p_issuer`` for ``oidc``, an issuer
  given for ``google`` or ``microsoft``, and an issuer that is not an absolute ``https://`` URL
  naming a host (below);
* a handle A142 does not vouch for: ``22023`` as well, as the contract states, with its own message
  so a test can tell this refusal from the argument checks. A handle matching no row, a handle of
  another purpose, a handle stored for another provider and a NULL handle are the same refusal, so
  nothing in the answer tells an operator which installation secrets exist.

**The issuer rule** is the one ``routes_operator.ISSUER_PATTERN`` holds, spelled identically here
and asserted identical by ``tests/m01/test_sign_in_provider_routes.py``: ``https://``, then a host
that starts with a letter or digit and holds only letters, digits, hyphens and dots, an optional
port, and an optional path or query of printable ASCII without ``#``. So no other scheme, no
userinfo (``@`` cannot follow the host), no fragment, no whitespace, and no bare host.
``oaf-auth`` will fetch discovery from this URL (oaf-api#130), which is why it is held here and not
only in the route: the definer is the thing that writes. Bracketed IP literals are refused too; an
OIDC issuer is a name.

The checks run before the ``UPDATE``, so a refused call raises and writes nothing; it never answers
by writing zero rows. ``tests/db/test_m01_sign_in_provider.py`` asserts the exception first and the
unchanged row second, and replaces A142 with ``RETURN true`` to measure that the handle refusals
stop refusing.

**One provider at a time.** The write merges into ``sign_in_providers`` keyed by provider, so
configuring Microsoft does not unconfigure Google. The entry is ``{client_id, issuer?,
secret_handle}``; ``getSignInSettings`` and ``getSignInOptions`` already read that column as an
object keyed by provider. The column is ``NOT NULL DEFAULT '{}'`` on the one row ``0001_identity``
inserts, so there is nothing to coalesce and no row to create.

**A142's owner's ``EXECUTE`` on A46.** M3's contract has A142's body refuse unless the credential in
scope is the operator's, and its owner ``oaf_installation_secret_reader`` holds "``EXECUTE`` on
``oaf.current_credential_is_operator()``, for A142". M1 creates A46, so the grant is made in this
chain (``0006_vault_owner_operator_check``'s reason), by A46's owner under the momentary grant; the
schema ``USAGE`` that makes it callable is ``oaf/0015_sign_in_check_usage``.

**The number.** The head computed from the scripts on ``origin/main`` is
``0017_owner_switches_suspended`` (oaf-api#262, on ``0016_two_factor``), so this is ``0018``.
A142 is created by M3's chain, which runs after this one; a plpgsql body binds the call when it
runs, and the ``EXECUTE`` on A142 goes with the function, in the chain that creates it.

The definer is one plain string literal, because the guard reads its expected body from this
file's own text.
"""

from alembic import op

from oaf_api.db.guard.manifest import OPERATOR_CHECK, SECRET_READER, SETTINGS_WRITER

revision = "0018_sign_in_provider"
down_revision = "0017_owner_switches_suspended"
branch_labels = None
depends_on = None

SIGNATURE = "oaf.write_sign_in_provider(text,text,text,uuid)"

# The provider list is the contract's (``startRedirectLogin``: ``google``, ``microsoft``, ``oidc``)
# and ``getSignInOptions`` reads it: a provider outside it would be stored, reported as configured,
# and never offered.
A134 = """CREATE FUNCTION oaf.write_sign_in_provider(p_provider text, p_client_id text,
  p_issuer text, p_secret_handle uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'write_sign_in_provider: operator only' USING ERRCODE = '42501';
  END IF;
  IF p_provider IS NULL OR p_provider NOT IN ('google', 'microsoft', 'oidc')
     OR p_client_id IS NULL OR btrim(p_client_id) = ''
     OR (p_provider = 'oidc') <> (p_issuer IS NOT NULL)
     OR COALESCE(p_issuer
          !~ '^https://[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?([/?][!-"$-~]*)?$', false) THEN
    RAISE EXCEPTION 'write_sign_in_provider: invalid argument' USING ERRCODE = '22023';
  END IF;
  IF NOT oaf.is_sign_in_provider_secret(p_secret_handle, p_provider) THEN
    RAISE EXCEPTION 'write_sign_in_provider: not a sign-in provider secret'
      USING ERRCODE = '22023';
  END IF;
  UPDATE m01_identity.installation_auth_settings
     SET sign_in_providers = sign_in_providers || jsonb_build_object(
           p_provider, jsonb_strip_nulls(jsonb_build_object(
             'client_id', p_client_id,
             'issuer', p_issuer,
             'secret_handle', p_secret_handle::text)))
   WHERE id;
END
$$"""

# The momentary grants (oaf-api#21). A46's owner grants its EXECUTE, as ``0008`` does; then A134
# is created as its own owner, as ``0013`` creates A133. The owner's column grants on
# ``installation_auth_settings`` are ``0013``'s -- ``SELECT (id, sign_in_providers)`` and
# ``UPDATE (signup_mode, signup_email_domains, sign_in_providers)`` -- which is exactly what this
# body reads and writes, so no table privilege is added here. Its ``EXECUTE`` on A46 is ``0013``'s.
STATEMENTS = (
    f"GRANT {OPERATOR_CHECK} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"SET ROLE {OPERATOR_CHECK}",
    f"GRANT EXECUTE ON FUNCTION oaf.current_credential_is_operator() TO {SECRET_READER}",
    "RESET ROLE",
    f"REVOKE {OPERATOR_CHECK} FROM oaf_owner",
    f"GRANT {SETTINGS_WRITER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {SETTINGS_WRITER}",
    f"SET ROLE {SETTINGS_WRITER}",
    A134,
    f"REVOKE EXECUTE ON FUNCTION {SIGNATURE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO oaf_app",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {SETTINGS_WRITER}",
    f"REVOKE {SETTINGS_WRITER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
