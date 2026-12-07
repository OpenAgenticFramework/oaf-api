# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""oaf-api#228: two-factor enrolment, the login challenge and step-up.

Coordinator rulings of 2026-11-05 (security design), on oaf-api#228, which this file builds:

* ``oaf.session_of(text)``: the user, refresh family, tenant and ``auth_time`` of one **live**
  ``session`` credential, named by its hash. ``oaf-auth`` serves ``stepUp`` and the three
  ``/v1/me/two-factor`` routes and holds no ``SELECT`` on ``oaf.credentials`` and no ``EXECUTE`` on
  ``oaf.current_subject()``, so without this it cannot tell who is calling. Owned by
  ``oaf_owner``, ``EXECUTE`` to ``oaf_auth`` only. An unknown, revoked, expired, non-session or
  NULL hash answers **no row** and never raises, so the answer says nothing about which of those
  it was. A ``restore`` session is not a live session for this purpose either: it is admitted only
  to ``restoreCurrentTenant`` and reads (ruling R16), and none of its callers here is a read.
* ``oaf.tenant_two_factor_policy(uuid)``: whether the named tenant requires a second factor of the
  **presenting session's** user, and whether that user owns it as a publisher. The user is taken
  from the credential the transaction is scoped to, never from an argument, and the answer is no
  row unless that user holds a membership in an ``active`` tenant of that id.
* ``m01_identity.second_factor_attempts``: the pending second step of a password or redirect
  login. The attempt id is a bearer value: only its sha256 is stored. Five minutes on the database
  clock, single use; written by ``oaf_auth`` alone.

**One deviation from the ruling, and why.** The ruling gives ``tenant_two_factor_policy`` the same
owner as ``session_of``, ``oaf_owner``. That owner cannot answer it: ``tenant_auth_policy`` is a
tenant table with row-level security ``ENABLE`` **and** ``FORCE`` (repository rule 1), ``FORCE``
applies to the table's owner, and ``oaf_owner`` is not ``BYPASSRLS`` (measured in ``pg_roles``).
Its ``tenant_wall`` admits only rows of ``oaf.current_tenant()``, which is the tenant of the
presented credential -- the tenant being switched **from** -- so the row of the tenant being
switched **to** is invisible and every answer would read ``require_two_factor = false``. A guard
that fails open by reading nothing is the outcome to refuse, so the function is owned by a new
``NOLOGIN`` role, ``oaf_factor_policy``, which is ``BYPASSRLS`` and holds nothing but the column
``SELECT``s this one body reads. Narrower than ``oaf_owner``, which owns every table here; the body
confines itself to the caller's own membership, which is what makes bypassing the wall safe.

**One column the ruling did not list.** ``second_factor_attempts.auth_method``: the method of the
first step (``password`` or the redirect provider), so the session ``completeSecondFactor`` mints
records how the user really signed in, and its ``login`` audit says so. Without it a Google login
completed with a code would be recorded as a password login.

**Security review, round 1 (coordinator rulings on oaf-api#265).**

* Wrong codes are counted. Per attempt: ``second_factor_attempts.failed_codes``, and the fifth
  wrong code burns the attempt (``consumed_at``). Per user: ``two_factor.failed_codes``,
  ``failures_since`` and ``codes_refused_until``, so five wrong codes inside 15 minutes refuse
  every code of that user for the next 15 minutes, all on the database clock. The per-user count
  lives on the factor's row because every code check already locks that row: the lock serialises
  the count across replicas.
* ``oaf_auth`` may ``DELETE`` from ``second_factor_attempts``: minting an attempt first removes
  that user's consumed and expired ones, so the table does not grow with every login.
* ``oaf.owns_a_publisher_tenant()``: ``removeTwoFactor`` refuses an owner of a publisher tenant in
  any state, suspended included, which ``tenant_two_factor_policy`` cannot answer because it
  answers only for an active tenant. Same owner, same column grants, no new privilege.

The bodies are plain string literals, not f-strings: the coverage guard reads a definer's expected
body by walking this file's string constants, and an f-string is invisible to it.
"""

from alembic import op

SCHEMA = "m01_identity"
FACTOR_POLICY = "oaf_factor_policy"

revision = "0016_two_factor"
down_revision = "0015_member_reset_token"
branch_labels = None
depends_on = None

TABLES = (
    f"""
    CREATE TABLE {SCHEMA}.second_factor_attempts (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        user_id uuid NOT NULL REFERENCES {SCHEMA}.users (id) ON DELETE CASCADE,
        attempt_hash text NOT NULL UNIQUE CHECK (attempt_hash ~ '^[0-9a-f]{{64}}$'),
        auth_method text NOT NULL
            CHECK (auth_method IN ('password', 'google', 'microsoft', 'oidc')),
        created_at timestamptz NOT NULL DEFAULT now(),
        expires_at timestamptz NOT NULL DEFAULT now() + interval '5 minutes',
        consumed_at timestamptz,
        failed_codes integer NOT NULL DEFAULT 0 CHECK (failed_codes >= 0)
    )
    """,
    f"CREATE INDEX second_factor_attempts_user_idx ON {SCHEMA}.second_factor_attempts (user_id)",
    f"REVOKE ALL ON {SCHEMA}.second_factor_attempts FROM PUBLIC",
    # Written by oaf-auth alone. consumed_at and failed_codes are the columns a later statement
    # changes: a wrong code counts on the attempt, and the fifth burns it. The DELETE is the sweep
    # of one user's dead attempts when that user is handed a new one; it is table-wide because a
    # DELETE grant has no column form, and its one statement names the user and only rows that are
    # consumed or expired.
    f"GRANT SELECT, INSERT, DELETE ON {SCHEMA}.second_factor_attempts TO oaf_auth",
    f"GRANT UPDATE (consumed_at, failed_codes) ON {SCHEMA}.second_factor_attempts TO oaf_auth",
    # The per-user count of wrong codes, on the factor's own row, so the row lock every code check
    # already takes is what serialises the count: two replicas checking codes for one user at once
    # cannot both read "under the limit". Database clock only. oaf_auth already holds UPDATE on
    # the whole of two_factor (0001), so no grant changes.
    f"""
    ALTER TABLE {SCHEMA}.two_factor
        ADD COLUMN failed_codes integer NOT NULL DEFAULT 0 CHECK (failed_codes >= 0),
        ADD COLUMN failures_since timestamptz,
        ADD COLUMN codes_refused_until timestamptz
    """,
)

# One row only for a live session. The predicates are A129's, less its operator join, so "live"
# means the same thing to the operator gate and to oaf-auth.
SESSION_OF = """CREATE FUNCTION oaf.session_of(p_hash text)
RETURNS TABLE (user_id uuid, refresh_family_id uuid, tenant_id uuid, auth_time timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN QUERY
  SELECT c.subject_id, c.refresh_family_id, c.tenant_id, c.auth_time
    FROM oaf.credentials c
   WHERE p_hash IS NOT NULL
     AND c.hash = p_hash
     AND c.kind = 'session'
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.auth_method IS DISTINCT FROM 'restore'
     AND c.subject_id IS NOT NULL;
END
$$"""

# The user is the presented credential's subject, read here from the transaction's own scope, so
# no caller can name another user. No row unless that user is a member of an active tenant with
# this id: the answer is about the caller's own membership and nothing else.
TENANT_POLICY = """CREATE FUNCTION oaf.tenant_two_factor_policy(p_tenant uuid)
RETURNS TABLE (require_two_factor boolean, is_publisher_owner boolean)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
BEGIN
  SELECT c.subject_id INTO caller
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND c.kind = 'session'
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.auth_method IS DISTINCT FROM 'restore';
  IF caller IS NULL OR p_tenant IS NULL THEN
    RETURN;
  END IF;
  RETURN QUERY
  SELECT COALESCE(p.require_two_factor, false),
         (l.is_publisher AND m.role = 'owner')
    FROM oaf.memberships m
    JOIN oaf.tenant_links l ON l.tenant_id = m.tenant_id
    LEFT JOIN m01_identity.tenant_auth_policy p ON p.tenant_id = m.tenant_id
   WHERE m.user_id = caller
     AND m.tenant_id = p_tenant
     AND l.state = 'active';
END
$$"""

# removeTwoFactor's publisher half: whether the presenting session's user owns **any** publisher
# tenant, in any state. Not tenant_two_factor_policy, which answers only for an active tenant
# because it gates a switch into one: M01 says the refusal is "always" for an owner of a publisher
# tenant, and a suspended publisher is still one. The user is the credential's subject, read from
# the transaction's own scope; NULL when that credential is not a live session, which the caller
# treats as a refusal.
OWNS_PUBLISHER = """CREATE FUNCTION oaf.owns_a_publisher_tenant()
RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
BEGIN
  SELECT c.subject_id INTO caller
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND c.kind = 'session'
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.auth_method IS DISTINCT FROM 'restore';
  IF caller IS NULL THEN
    RETURN NULL;
  END IF;
  RETURN EXISTS (
    SELECT 1
      FROM oaf.memberships m
      JOIN oaf.tenant_links l ON l.tenant_id = m.tenant_id
     WHERE m.user_id = caller
       AND m.role = 'owner'
       AND l.is_publisher);
END
$$"""

AS_OWNER = (
    SESSION_OF,
    "REVOKE EXECUTE ON FUNCTION oaf.session_of(text) FROM PUBLIC",
    "GRANT EXECUTE ON FUNCTION oaf.session_of(text) TO oaf_auth",
)

# ``oaf_factor_policy``: the policy reader alone. Every grant is by column, and it reads no hash
# other than the one it is scoped to and no table it does not join.
AS_FACTOR_POLICY = (
    f"GRANT USAGE ON SCHEMA oaf TO {FACTOR_POLICY}",
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {FACTOR_POLICY}",
    f"GRANT SELECT (hash, tenant_id, kind, subject_id, revoked, expires_at, auth_method) "
    f"ON oaf.credentials TO {FACTOR_POLICY}",
    f"GRANT SELECT (user_id, tenant_id, role) ON oaf.memberships TO {FACTOR_POLICY}",
    f"GRANT SELECT (tenant_id, state, is_publisher) ON oaf.tenant_links TO {FACTOR_POLICY}",
    f"GRANT SELECT (tenant_id, require_two_factor) "
    f"ON {SCHEMA}.tenant_auth_policy TO {FACTOR_POLICY}",
    f"GRANT {FACTOR_POLICY} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {FACTOR_POLICY}",
    f"SET ROLE {FACTOR_POLICY}",
    TENANT_POLICY,
    "REVOKE EXECUTE ON FUNCTION oaf.tenant_two_factor_policy(uuid) FROM PUBLIC",
    "GRANT EXECUTE ON FUNCTION oaf.tenant_two_factor_policy(uuid) TO oaf_auth",
    OWNS_PUBLISHER,
    "REVOKE EXECUTE ON FUNCTION oaf.owns_a_publisher_tenant() FROM PUBLIC",
    "GRANT EXECUTE ON FUNCTION oaf.owns_a_publisher_tenant() TO oaf_auth",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {FACTOR_POLICY}",
    f"REVOKE {FACTOR_POLICY} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*TABLES, *AS_OWNER, *AS_FACTOR_POLICY):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
