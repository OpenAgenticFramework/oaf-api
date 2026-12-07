# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A2 ``oaf.add_membership(token_hash text) -> uuid``: accepting an invitation (Task 21).

The signature was ruled on 2026-11-01 (M01 section 2, contracts README list A2).
``acceptInvitation`` calls it under the **invitee's** ``session``, which belongs to another tenant,
so the invitation row sits behind a wall the caller cannot see. The only argument is the sha256 of
the invitation token; the tenant, the role and the teams come from the invitation row it finds,
never from an argument, and the user is the caller's own subject.

Its owner, ``oaf_invitation_accept`` (``NOLOGIN BYPASSRLS``), reads and updates ``invitations``;
inserts ``memberships`` and team members; and reads the columns of the caller's own credential row
and user row that the match needs. Nothing else: in particular no grant on any outbox, which no
``oaf`` definer's owner may hold (ruling R38). So the inviting tenant's
``identity.invitation.accepted`` and ``identity.member.added`` events are not written here; where
they are written is an open contract question (reported on oaf-api#12).

A team deleted after the invitation was sent is taken out of the invitation by ``deleteTeam`` in its
own transaction, so the team rows this inserts always have their team.
"""

from alembic import op

SCHEMA = "m01_identity"
ACCEPT = "oaf_invitation_accept"
SIGNATURE = "oaf.add_membership(text)"

revision = "0003_add_membership"
down_revision = "0002_authority_definers"
branch_labels = None
depends_on = None

# SQLSTATEs the API maps to its error codes (class OA is not used by Postgres):
#   OA001 auth.invitation_invalid  (unknown, accepted or revoked)
#   OA002 auth.invitation_expired
#   OA003 auth.invitation_email_mismatch
#   OA004 auth.already_member      (the caller is already a member of the inviting tenant)
#   OA005 the caller holds no live session for the tenant in scope (a non-session credential)
DEFINER = """CREATE FUNCTION oaf.add_membership(p_token_hash text) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_user uuid;
  caller_email text;
  inv record;
  new_id uuid;
BEGIN
  IF p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'add_membership: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT c.subject_id INTO caller_user
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind = 'session';
  IF caller_user IS NULL THEN
    RAISE EXCEPTION 'add_membership: no live session' USING ERRCODE = 'OA005';
  END IF;
  SELECT u.email INTO caller_email
    FROM m01_identity.users u
   WHERE u.id = caller_user AND u.email_verified_at IS NOT NULL AND u.disabled_at IS NULL;
  SELECT i.tenant_id, i.id, i.email, i.role, i.team_ids, i.expires_at
    INTO inv
    FROM m01_identity.invitations i
   WHERE i.token_hash = p_token_hash AND i.accepted_at IS NULL AND i.revoked_at IS NULL
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'add_membership: not a usable invitation' USING ERRCODE = 'OA001';
  END IF;
  IF inv.expires_at <= now() THEN
    RAISE EXCEPTION 'add_membership: the invitation has expired' USING ERRCODE = 'OA002';
  END IF;
  IF caller_email IS NULL OR lower(caller_email) <> lower(inv.email) THEN
    RAISE EXCEPTION 'add_membership: another email address' USING ERRCODE = 'OA003';
  END IF;
  new_id := gen_random_uuid();
  BEGIN
    WITH accepted AS (
      UPDATE m01_identity.invitations SET accepted_at = now()
       WHERE tenant_id = inv.tenant_id AND id = inv.id AND accepted_at IS NULL
      RETURNING tenant_id, id, role, team_ids
    ), member AS (
      INSERT INTO oaf.memberships (id, user_id, tenant_id, role)
      SELECT new_id, caller_user, a.tenant_id, a.role FROM accepted a
    )
    INSERT INTO m01_identity.team_members (tenant_id, team_id, membership_id)
    SELECT a.tenant_id, t.team_id, new_id
      FROM accepted a, unnest(a.team_ids) AS t(team_id);
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'add_membership: already a member' USING ERRCODE = 'OA004';
  END;
  RETURN new_id;
END
$$"""

GRANTS = (
    f"REVOKE EXECUTE ON FUNCTION {SIGNATURE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO oaf_app",
    # What the body needs, and nothing else.
    f"GRANT USAGE ON SCHEMA oaf, {SCHEMA} TO {ACCEPT}",
    "GRANT SELECT (hash, tenant_id, kind, subject_id, revoked, expires_at) ON oaf.credentials "
    f"TO {ACCEPT}",
    f"GRANT SELECT (id, email, email_verified_at, disabled_at) ON {SCHEMA}.users TO {ACCEPT}",
    f"GRANT SELECT, UPDATE ON {SCHEMA}.invitations TO {ACCEPT}",
    f"GRANT INSERT ON oaf.memberships, {SCHEMA}.team_members TO {ACCEPT}",
)

# Hand the definer to its owner: the baseline's momentary grant, taken back at once.
OWNERS = (
    f"GRANT {ACCEPT} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {ACCEPT}",
    f"ALTER FUNCTION {SIGNATURE} OWNER TO {ACCEPT}",
    f"REVOKE CREATE ON SCHEMA oaf FROM {ACCEPT}",
    f"REVOKE {ACCEPT} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (DEFINER, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
