# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A139 ``oaf.my_profile()`` and A140 ``oaf.update_my_profile(text, text, text)``: the signed-in
user's own profile (M01 sections 2 and 3, ruled 2026-11-03, oaf-api#131).

``oaf_app`` holds no privilege on ``m01_identity.users`` (M01 section 1: it reads member profiles
only through A6), so ``getCurrentUser`` and ``updateCurrentUser`` reach the caller's own row
through these two and nothing else.

**Who the user is.** Both bodies check ``oaf.current_credential_kind()`` first and then take the
user from ``oaf.current_subject()``; neither takes a user argument, so no request can name
somebody else's profile. A139 answers one row for a live ``session`` and no row for any other kind
or for a session with no subject. A140 refuses any other kind with
``auth.credential_kind_not_accepted`` and updates no row for a session with no subject. NULL in
any argument means "unchanged".

**The owner, ``oaf_profile_owner``** (``NOLOGIN``, not ``BYPASSRLS``: both tables are global and
carry no row-level security), shared by the two. Its grants are column grants and nothing more:
``SELECT (id, name, email, language, theme)`` and ``UPDATE (name, language, theme)`` on ``users``,
and ``SELECT (user_id, enrolled_at)`` on ``two_factor``. No ``password_hash``, no ``disabled_at``,
no sealed seed. Its ``EXECUTE`` on the two context functions and its ``USAGE`` on ``oaf`` are
``oaf/0010_profile_grants``'s, the chain that creates those functions.

**A7 ``oaf.my_memberships()`` is dropped here** (withdrawn 2026-11-03; A141 in M2's chain replaces
it). ``0002_authority_definers`` still creates it, so a fresh install builds it and removes it in
one upgrade; ``oaf/0010`` drops it too, for a database migrated before this revision.

**Validation is the route's, and repeated here.** ``updateCurrentUser`` refuses a bad body with
``request.validation`` before it opens a transaction; A140 refuses the same values with the same
code (``P0001``), so an in-process caller that skips the route still cannot write a blank name or
an unknown language. The table's own checks cover ``language`` and ``theme`` a third time.

Each definer is one plain string literal, not an f-string, because the guard reads its expected
body out of this file's text.
"""

from alembic import op

from oaf_api.db.guard.manifest import PROFILE_OWNER

SCHEMA = "m01_identity"
SIGNATURES = ("oaf.my_profile()", "oaf.update_my_profile(text, text, text)")

revision = "0009_my_profile"
down_revision = "0008_egress_writer_grants"
branch_labels = None
depends_on = None

DEFINERS = (
    # A139.
    """CREATE FUNCTION oaf.my_profile()
RETURNS TABLE (user_id uuid, name text, email text, language text, theme text,
               two_factor_enrolled boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_user uuid;
BEGIN
  IF oaf.current_credential_kind() IS DISTINCT FROM 'session' THEN
    RETURN;
  END IF;
  caller_user := oaf.current_subject();
  IF caller_user IS NULL THEN
    RETURN;
  END IF;
  RETURN QUERY
    SELECT u.id, u.name, u.email, u.language, u.theme, f.enrolled_at IS NOT NULL
      FROM m01_identity.users u
      LEFT JOIN m01_identity.two_factor f ON f.user_id = u.id
     WHERE u.id = caller_user;
END
$$""",
    # A140. The UPDATE names no column by an unqualified identifier that is also an output column,
    # so the plpgsql variable conflict rule never decides which one a name means.
    """CREATE FUNCTION oaf.update_my_profile(p_name text, p_language text, p_theme text)
RETURNS TABLE (user_id uuid, name text, email text, language text, theme text,
               two_factor_enrolled boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_user uuid;
  new_name text;
BEGIN
  IF oaf.current_credential_kind() IS DISTINCT FROM 'session' THEN
    RAISE EXCEPTION 'auth.credential_kind_not_accepted' USING ERRCODE = 'P0001';
  END IF;
  new_name := btrim(p_name);
  IF p_name IS NOT NULL AND (length(new_name) < 1 OR length(new_name) > 200) THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  IF p_language IS NOT NULL AND p_language NOT IN ('en', 'es') THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  IF p_theme IS NOT NULL AND p_theme NOT IN ('light', 'dark', 'system') THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  caller_user := oaf.current_subject();
  IF caller_user IS NULL THEN
    RETURN;
  END IF;
  UPDATE m01_identity.users u
     SET name = COALESCE(new_name, u.name),
         language = COALESCE(p_language, u.language),
         theme = COALESCE(p_theme, u.theme)
   WHERE u.id = caller_user;
  RETURN QUERY
    SELECT u.id, u.name, u.email, u.language, u.theme, f.enrolled_at IS NOT NULL
      FROM m01_identity.users u
      LEFT JOIN m01_identity.two_factor f ON f.user_id = u.id
     WHERE u.id = caller_user;
END
$$""",
)

GRANTS = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    *(f"GRANT EXECUTE ON FUNCTION {sig} TO oaf_app" for sig in SIGNATURES),
    # What the two bodies need, column by column, and nothing else.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {PROFILE_OWNER}",
    f"GRANT SELECT (id, name, email, language, theme) ON {SCHEMA}.users TO {PROFILE_OWNER}",
    f"GRANT UPDATE (name, language, theme) ON {SCHEMA}.users TO {PROFILE_OWNER}",
    f"GRANT SELECT (user_id, enrolled_at) ON {SCHEMA}.two_factor TO {PROFILE_OWNER}",
)

# Hand both definers to their owner: the baseline's momentary grant, taken back at once.
OWNERS = (
    f"GRANT {PROFILE_OWNER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {PROFILE_OWNER}",
    *(f"ALTER FUNCTION {sig} OWNER TO {PROFILE_OWNER}" for sig in SIGNATURES),
    f"REVOKE CREATE ON SCHEMA oaf FROM {PROFILE_OWNER}",
    f"REVOKE {PROFILE_OWNER} FROM oaf_owner",
)

# A7, withdrawn: replaced by A141 (m02_tenancy.my_workspaces).
WITHDRAWN = ("DROP FUNCTION IF EXISTS oaf.my_memberships()",)


def upgrade() -> None:
    for statement in (*DEFINERS, *GRANTS, *OWNERS, *WITHDRAWN):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
