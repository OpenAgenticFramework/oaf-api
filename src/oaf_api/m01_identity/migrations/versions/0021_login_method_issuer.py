# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""oaf-api#130: the issuer a login method was linked under, and Microsoft's tenant in A134.

**1. A login method is keyed by provider, issuer and subject** (coordinator ruling 1 on PR #279).
A subject is unique only within the issuer that assigned it (OIDC Core 2), and a generic provider's
issuer is configuration an operator can change: keyed by ``(provider, subject)``, repointing
``oidc`` at another identity provider let that provider's user with the same ``sub`` sign in as the
existing link's user. ``login_methods.issuer`` records the issuer that verified the token --
Google's canonical one, a Microsoft token's own tenant issuer, or the generic provider's discovered
issuer -- and the callback matches all three (``oidc._ISSUE_HANDOFF``).

* ``issuer`` is **NOT NULL for every provider but ``password``**, and NULL for ``password``: one
  CHECK, ``(provider = 'password') = (issuer IS NULL)``.
* ``UNIQUE (provider, subject)`` is replaced by ``UNIQUE NULLS NOT DISTINCT (provider, issuer,
  subject)``, so a ``password`` row (no issuer) stays unique by ``(provider, subject)`` as before.
* **No backfill.** Nothing in the migration chain or the code writes a ``login_methods`` row of a
  provider other than ``password``: ``accounts._PASSWORD_METHOD`` and A131
  (``0019_first_admin_rows``, the first admin's row) are the only writers, both ``password``. So
  there is no row the CHECK can refuse; an installation that somehow holds one fails this
  migration loudly rather than keeping a link nothing can match.

``oaf_auth`` already holds table-level ``SELECT``, ``INSERT``, ``UPDATE`` and ``DELETE`` on
``login_methods`` (``0001_identity``), so the column needs no grant.

**2. A134 replaced in place: Microsoft names its tenant** (coordinator ruling 2 on PR #279).
Microsoft is single-tenant by default. ``p_issuer`` is now required for ``microsoft`` as well as
``oidc``, and for ``microsoft`` it must match ``oidc.MICROSOFT_ISSUER_PATTERN``:
``https://login.microsoftonline.com/<tenant>/v2.0`` where ``<tenant>`` is one lowercase Entra tenant
id, or -- the explicit opt-in, written by the operator and never a default -- ``organizations``,
``consumers`` or ``common``. The callback admits a token only for a ``tid`` that the configured
tenant admits. A Microsoft entry stored before this revision has no issuer, so
``oidc._config`` reads it as not configured until the operator writes it again; nothing falls back
to ``common``. Google still takes no issuer. Same signature, owner and grants, so the guard's pin
moves to this revision with ``replaces`` naming ``0018_sign_in_provider``.

**The number.** This PR's own ``0020_redirect_login_secrets`` parents on
``0019_first_admin_rows`` (PR #277, on ``main``), and this one on it.

The definer is one plain string literal, because the guard reads its expected body from this
file's own text.
"""

from alembic import op

from oaf_api.db.guard.manifest import SETTINGS_WRITER

revision = "0021_login_method_issuer"
down_revision = "0020_redirect_login_secrets"
branch_labels = None
depends_on = None

SCHEMA = "m01_identity"

# The patterns are ``routes_operator.ISSUER_PATTERN`` and ``oidc.MICROSOFT_ISSUER_PATTERN``, spelled
# identically; ``tests/m01/test_sign_in_provider_routes.py`` asserts both appear here verbatim.
A134 = """CREATE OR REPLACE FUNCTION oaf.write_sign_in_provider(p_provider text, p_client_id text,
  p_issuer text, p_secret_handle uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'write_sign_in_provider: operator only' USING ERRCODE = '42501';
  END IF;
  IF p_provider IS NULL OR p_provider NOT IN ('google', 'microsoft', 'oidc')
     OR p_client_id IS NULL OR btrim(p_client_id) = ''
     OR (p_provider = 'google') = (p_issuer IS NOT NULL)
     OR COALESCE(p_issuer
          !~ '^https://[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?([/?][!-"$-~]*)?$', false)
     OR (p_provider = 'microsoft' AND p_issuer !~ ('^https://login[.]microsoftonline[.]com/'
       || '([0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|organizations|consumers|common)/v2[.]0$'))
  THEN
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

STATEMENTS = (
    f"ALTER TABLE {SCHEMA}.login_methods "
    "ADD COLUMN issuer text CHECK (issuer ~ '^https://'), "
    "ADD CONSTRAINT login_methods_issuer_unless_password "
    "CHECK ((provider = 'password') = (issuer IS NULL)), "
    "DROP CONSTRAINT login_methods_provider_subject_key, "
    "ADD CONSTRAINT login_methods_provider_issuer_subject_key "
    "UNIQUE NULLS NOT DISTINCT (provider, issuer, subject)",
    # A134 in place, as its own owner under the momentary grant (0018's shape).
    f"GRANT {SETTINGS_WRITER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {SETTINGS_WRITER}",
    f"SET ROLE {SETTINGS_WRITER}",
    A134,
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {SETTINGS_WRITER}",
    f"REVOKE {SETTINGS_WRITER} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
