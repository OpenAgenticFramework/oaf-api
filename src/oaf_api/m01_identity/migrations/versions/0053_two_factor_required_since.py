# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A workspace that requires two-factor holds its unenrolled members to enrolment (oaf-api#91).

``tenant_auth_policy.require_two_factor`` could only ever be satisfied by somebody who had already
enrolled: a login asks for a code only when the user is enrolled, and entering the workspace
answered ``auth.step_up_required``, which a user with no seed cannot answer. So turning the setting
on locked out every member who had not set two-factor up. This revision carries the two pieces the
fix needs that live in the database.

**``tenant_auth_policy.require_two_factor_since``**: when the setting was last turned **on**, NULL
while it is off. The gate below is applied only to a session whose login is at or after it, so an
admin who turns the setting on does not cut off the people already signed in -- they are held at
their next login (M01 section 2, as amended for this ticket). ``updateTenantAuthPolicy`` writes it
in the same statement that writes the flag: ``now()`` when the flag goes on, NULL when it goes off,
and the existing value, NULL included, when an already-on policy is written again, so
re-saving the same setting does not restart the grace.

A row migrated from before this revision carries NULL **with the flag on**, which is a policy whose
start is unknown rather than a policy that is off. The upgrade backfills those rows with ``now()``,
and the body below treats a NULL start under an on flag as "since always" rather than as "never":
the one that fails open is the reading that keeps the defect this ticket removes.

The backfill lifts ``FORCE`` for its one statement and puts it back in the same transaction, as
``m06_agents/frozen_backfill.py`` does: the migrate login owns the table but carries no tenant, so
under a forced wall the ``UPDATE`` matches no row, raises nothing, and leaves every member already
signed in to such a workspace cut off at once.

**``oaf.current_session_enrolment_required()``**: whether the session this transaction is scoped to
is held to enrolment by **its own tenant's** policy -- the policy is on, started at or before this
session's login, and the user has no confirmed enrolment. ``false`` for everything else, including a
credential that is not a live non-restore session, so no caller can tell those apart. The resolver
calls it beside the first-admin gate's own question (``m01_identity/resolver.py``), and the answer
is ORed with it: one gate, two reasons to be held, one code
(``auth.two_factor_enrolment_required``).

The user and the tenant are taken from the credential the transaction is scoped to and never from
an argument -- the function takes none -- so no request can ask the question about anybody else.

**The owner is ``oaf_factor_policy``**, the owner of ``oaf.tenant_two_factor_policy`` already, for
the same reason: ``m01_identity.tenant_auth_policy`` carries ``FORCE`` row-level security and
``oaf_owner`` is not ``BYPASSRLS``, so a non-bypassing owner reads no policy row at all and the
guard would answer "no second factor required" for every workspace -- a guard that fails open by
reading nothing. The body confines itself to the tenant the transaction is already scoped to, which
is what makes bypassing the wall safe here. It gains three column grants and no table privilege:
``oaf.credentials (auth_time)``, ``m01_identity.two_factor (user_id, enrolled_at)`` and
``m01_identity.tenant_auth_policy (require_two_factor_since)``.

``EXECUTE`` goes to ``oaf_app`` alone: the question is asked of a **bearer**, in the resolver, and
``oaf-auth``'s own cookie-authenticated gate answers a refresh family, which carries no credential
hash for this body to read. ``switchTenant`` is the one cookie-authenticated operation the policy
decides, and ``SessionService.switch`` decides it from
``oaf.tenant_two_factor_policy`` as it always has.

The definer is one plain string literal, not an f-string, because the guard reads its expected body
out of this file's text.
"""

from alembic import op

from oaf_api.db.guard.manifest import FACTOR_POLICY

SCHEMA = "m01_identity"
SIGNATURE = "oaf.current_session_enrolment_required()"

revision = "0053_two_factor_required_since"
down_revision = "0052_invitation_email_id"
branch_labels = None
depends_on = None

COLUMN = (
    f"ALTER TABLE {SCHEMA}.tenant_auth_policy ADD COLUMN require_two_factor_since timestamptz",
    # A policy already on when this runs starts now: the members signed in at the upgrade keep
    # their session and are held at their next login, as when an admin turns the setting on.
    f"ALTER TABLE {SCHEMA}.tenant_auth_policy NO FORCE ROW LEVEL SECURITY",
    f"UPDATE {SCHEMA}.tenant_auth_policy SET require_two_factor_since = now() "
    "WHERE require_two_factor AND require_two_factor_since IS NULL",
    f"ALTER TABLE {SCHEMA}.tenant_auth_policy FORCE ROW LEVEL SECURITY",
)

DEFINER = """CREATE FUNCTION oaf.current_session_enrolment_required() RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  caller_tenant uuid;
  signed_in_at timestamptz;
BEGIN
  caller_tenant := NULLIF(current_setting('app.tenant_id', true), '')::uuid;
  SELECT c.subject_id, c.auth_time INTO caller, signed_in_at
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = caller_tenant
     AND c.kind = 'session'
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.auth_method IS DISTINCT FROM 'restore';
  IF caller IS NULL THEN
    RETURN false;
  END IF;
  IF EXISTS (SELECT 1 FROM m01_identity.two_factor f
              WHERE f.user_id = caller AND f.enrolled_at IS NOT NULL) THEN
    RETURN false;
  END IF;
  RETURN EXISTS (
    SELECT 1
      FROM m01_identity.tenant_auth_policy p
     WHERE p.tenant_id = caller_tenant
       AND p.require_two_factor
       AND (p.require_two_factor_since IS NULL
            OR signed_in_at IS NULL
            OR signed_in_at >= p.require_two_factor_since));
END
$$"""

GRANTS = (
    f"REVOKE EXECUTE ON FUNCTION {SIGNATURE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO oaf_app",
    # Beside the seven columns 0016 granted on oaf.credentials: the login time the grace turns on.
    f"GRANT SELECT (auth_time) ON oaf.credentials TO {FACTOR_POLICY}",
    f"GRANT SELECT (user_id, enrolled_at) ON {SCHEMA}.two_factor TO {FACTOR_POLICY}",
    f"GRANT SELECT (require_two_factor_since) ON {SCHEMA}.tenant_auth_policy TO {FACTOR_POLICY}",
)

# Hand the definer to its owner: the baseline's momentary grant, taken back at once.
OWNERS = (
    f"GRANT {FACTOR_POLICY} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {FACTOR_POLICY}",
    f"ALTER FUNCTION {SIGNATURE} OWNER TO {FACTOR_POLICY}",
    f"REVOKE CREATE ON SCHEMA oaf FROM {FACTOR_POLICY}",
    f"REVOKE {FACTOR_POLICY} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*COLUMN, DEFINER, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
