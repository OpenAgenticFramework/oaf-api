# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An owner may switch into their own suspended workspace (security review on oaf-api#262).

``0016_two_factor`` made ``oaf.tenant_two_factor_policy(uuid)`` answer only for a membership in an
``active`` tenant. ``switchTenant`` asks it for every target, so an owner of a suspended workspace
could not switch in at all: the policy answered no row and the switch was refused before the
suspension rule was ever applied. The coordinator ruling on PR #272 says an owner may: that is
M02's "you can still sign in, read and export", the kernel fake, and
``test_suspended_tenant_allows_owner_reads_only``.

So the body now answers for a membership in an ``active`` tenant, **or** in a ``suspended`` one when
that membership's role is ``owner``. Every other case is still no row: a builder or viewer of a
suspended workspace, a deleted workspace, and no membership at all. The user is still the presented
session's subject, read from the transaction's own scope, never an argument. The answer's columns
are unchanged, so the two-factor requirement applies to a suspended target exactly as to an active
one.

No new privilege: ``m.role`` is already one of the columns ``oaf_factor_policy`` may read (0016).
Replaced in place, so owner, grants and configuration are unchanged; ``oaf_owner`` acts as
``oaf_factor_policy`` for the one statement under the momentary grant, as 0016 did.

On a database upgraded from a release that shipped 0016 the guard's passes before this chain still
see 0016's body, which ``DefinerPin.replaces`` accepts until this revision has run.

Head computed from the scripts: ``0016_two_factor``.
"""

from alembic import op

FACTOR_POLICY = "oaf_factor_policy"

revision = "0017_owner_switches_suspended"
down_revision = "0016_two_factor"
branch_labels = None
depends_on = None

# The user is the presented credential's subject, read here from the transaction's own scope, so
# no caller can name another user. No row unless that user is a member of a tenant with this id
# that is active, or suspended with that member its owner: the answer is about the caller's own
# membership and nothing else.
TENANT_POLICY = """CREATE OR REPLACE FUNCTION oaf.tenant_two_factor_policy(p_tenant uuid)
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
     AND (l.state = 'active' OR (l.state = 'suspended' AND m.role = 'owner'));
END
$$"""

STATEMENTS = (
    f"GRANT {FACTOR_POLICY} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {FACTOR_POLICY}",
    f"SET ROLE {FACTOR_POLICY}",
    TENANT_POLICY,
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {FACTOR_POLICY}",
    f"REVOKE {FACTOR_POLICY} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
