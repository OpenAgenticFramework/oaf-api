# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Sign-up, email verification, password login and password reset (oaf-api#128).

Parent ``0009_my_profile`` (oaf-api#131, which landed first).

M01 sections 1 and 2 as ruled on 2026-11-03 (run-ahead and security check):

* ``login_attempts`` gains ``user_id`` (the user a redirect callback resolved) and
  ``handoff_issued_at`` (the 60-second window is measured from it). ``handoff_used_at`` already
  exists, from ``0001_identity``.
* ``email_tokens``: the purpose ``reset_password`` is spelled ``password_reset``, matching M13's
  template name; every ``verify_email`` token carries the pending password hash, name and language
  chosen by whoever caused it to be sent, and an invited sign-up's token carries the sha256 of the
  invitation token. No other purpose carries any of the four.
* **A136** ``oaf.login_memberships(uuid)``: the user's memberships with each tenant's state, so
  ``oaf_auth`` chooses the login tenant without a read of either authority table. Owner
  ``oaf_minting``, which already reads ``oaf.memberships``, ``oaf.tenant_links`` and
  ``oaf.lifecycle_ops``. ``setting_up`` is an ``active`` tenant whose sign-up row is still
  ``pending_key`` (ruling T13).
* **A137** ``oaf.check_signup_invitation(text, text)`` and **A138**
  ``oaf.accept_invitation_at_signup(uuid, text)``, owned by ``oaf_invitation_accept`` and
  executable by ``oaf_auth`` alone. Each body refuses 42501 unless ``session_user`` is ``oaf_auth``,
  so the ``BYPASSRLS`` body runs for no other login even if a grant drifts.

**``oaf_invitation_accept`` is not new on this database.** ``0003_add_membership`` created it as
A2's owner, with table-wide ``SELECT, UPDATE`` on ``invitations`` and ``INSERT`` on
``memberships`` and ``team_members``. This revision narrows those three to the column lists of
M01 section 1. What A2's body still needs beyond that list stays, and is named so nothing reads it
as A137's or A138's:
``SELECT`` on six ``oaf.credentials`` columns and on ``users.disabled_at`` (``0003``),
``SELECT (user_id, tenant_id)`` on ``oaf.memberships`` and ``UPDATE (tenant_id)`` on
``oaf.tenant_links`` (``0004``), and ``INSERT (id)`` on ``oaf.memberships`` (here, because A2 names
the id it inserts). Moving A2 to an owner of its own is a follow-up.

**A138 does not call ``m01_identity.write_membership_events`` (A110).** A110 accepts only a
membership whose user is ``oaf.current_subject()``, and a confirmation forwards no credential, so it
would refuse every call. The ``EXECUTE`` M01 section 1 lists is granted all the same, so the
negative control (``test_write_membership_events_still_refuses_...``) runs as the owner it names.
The invited path's two events join the sign-up events the ticket defers.

SQLSTATEs (class OA, as ``0003_add_membership``): OA001 ``auth.invitation_invalid``, OA002
``auth.invitation_expired``, OA003 ``auth.invitation_email_mismatch``.
"""

from alembic import op

SCHEMA = "m01_identity"
ACCEPT = "oaf_invitation_accept"
MINTING = "oaf_minting"
LOGIN_MEMBERSHIPS = "oaf.login_memberships(uuid)"
CHECK_INVITATION = "oaf.check_signup_invitation(text, text)"
ACCEPT_AT_SIGNUP = "oaf.accept_invitation_at_signup(uuid, text)"
WRITE_EVENTS = f"{SCHEMA}.write_membership_events(uuid)"
EVENTS = f"{SCHEMA}_membership_events"

revision = "0010_signup_and_password_login"
down_revision = "0009_my_profile"
branch_labels = None
depends_on = None

TABLES = (
    f"ALTER TABLE {SCHEMA}.login_attempts "
    f"ADD COLUMN user_id uuid REFERENCES {SCHEMA}.users (id) ON DELETE CASCADE, "
    "ADD COLUMN handoff_issued_at timestamptz",
    f"ALTER TABLE {SCHEMA}.email_tokens DROP CONSTRAINT email_tokens_purpose_check",
    f"ALTER TABLE {SCHEMA}.email_tokens ADD CONSTRAINT email_tokens_purpose_check "
    "CHECK (purpose IN ('verify_email', 'password_reset'))",
    f"""ALTER TABLE {SCHEMA}.email_tokens
        ADD COLUMN invitation_token_hash text
            CHECK (invitation_token_hash ~ '^[0-9a-f]{{64}}$'),
        ADD COLUMN pending_password_hash text,
        ADD COLUMN pending_name text,
        ADD COLUMN pending_language text CHECK (pending_language IN ('en', 'es')),
        ADD CONSTRAINT email_tokens_pending_only_for_verification CHECK (
            purpose = 'verify_email'
            OR (invitation_token_hash IS NULL AND pending_password_hash IS NULL
                AND pending_name IS NULL AND pending_language IS NULL)
        )""",
    f"CREATE INDEX email_tokens_user_purpose_idx ON {SCHEMA}.email_tokens (user_id, purpose)",
)

# A136. The executor is oaf_auth only and the user id is trusted from it, as for
# oaf.revoke_all_sessions; the body checks the login as well.
LOGIN_MEMBERSHIPS_DEFINER = """CREATE FUNCTION oaf.login_memberships(p_user uuid)
RETURNS TABLE (membership_id uuid, tenant_id uuid, role text, state text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF session_user <> 'oaf_auth' THEN
    RAISE EXCEPTION 'login_memberships: not the authentication service' USING ERRCODE = '42501';
  END IF;
  IF p_user IS NULL THEN
    RAISE EXCEPTION 'login_memberships: invalid argument' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY
  SELECT m.id, m.tenant_id, m.role,
         CASE
           WHEN l.state = 'active' AND EXISTS (
                  SELECT 1 FROM oaf.lifecycle_ops o
                   WHERE o.target_tenant_id = m.tenant_id
                     AND o.op = 'create'
                     AND o."by" = 'signup'
                     AND o.key_state = 'pending_key')
             THEN 'setting_up'
           ELSE l.state
         END
    FROM oaf.memberships m
    JOIN oaf.tenant_links l ON l.tenant_id = m.tenant_id
   WHERE m.user_id = p_user
   ORDER BY m.id;
END
$$"""

# A137: at signUp, for an invited sign-up. Writes nothing.
CHECK_INVITATION_DEFINER = """CREATE FUNCTION oaf.check_signup_invitation(p_token_hash text,
                                                  p_email text)
RETURNS void
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  inv record;
BEGIN
  IF session_user <> 'oaf_auth' THEN
    RAISE EXCEPTION 'check_signup_invitation: not the authentication service'
      USING ERRCODE = '42501';
  END IF;
  IF p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}$' OR p_email IS NULL THEN
    RAISE EXCEPTION 'check_signup_invitation: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT i.tenant_id, i.email, i.expires_at INTO inv
    FROM m01_identity.invitations i
   WHERE i.token_hash = p_token_hash AND i.accepted_at IS NULL AND i.revoked_at IS NULL;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'check_signup_invitation: not a usable invitation' USING ERRCODE = 'OA001';
  END IF;
  PERFORM 1 FROM oaf.tenant_links l WHERE l.tenant_id = inv.tenant_id AND l.state = 'active';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'check_signup_invitation: not a usable invitation' USING ERRCODE = 'OA001';
  END IF;
  IF inv.expires_at <= now() THEN
    RAISE EXCEPTION 'check_signup_invitation: the invitation has expired' USING ERRCODE = 'OA002';
  END IF;
  IF lower(inv.email) <> lower(btrim(p_email)) THEN
    RAISE EXCEPTION 'check_signup_invitation: another email address' USING ERRCODE = 'OA003';
  END IF;
END
$$"""

# A138: in the confirmEmailVerification transaction, after email_verified_at is set. Re-checks
# every condition of A137, reads the user's verified email itself, then accepts in one statement.
# Every row it writes carries the invitation's own tenant; a team_ids entry that is not a team of
# that tenant fails team_members' (tenant_id, team_id) foreign key and the whole acceptance rolls
# back as auth.invitation_invalid.
ACCEPT_AT_SIGNUP_DEFINER = """CREATE FUNCTION oaf.accept_invitation_at_signup(p_user uuid,
                                                     p_token_hash text)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  usr record;
  inv record;
  new_id uuid;
BEGIN
  IF session_user <> 'oaf_auth' THEN
    RAISE EXCEPTION 'accept_invitation_at_signup: not the authentication service'
      USING ERRCODE = '42501';
  END IF;
  IF p_user IS NULL OR p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'accept_invitation_at_signup: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT u.email, u.email_verified_at INTO usr FROM m01_identity.users u WHERE u.id = p_user;
  SELECT i.tenant_id, i.id, i.email, i.expires_at INTO inv
    FROM m01_identity.invitations i
   WHERE i.token_hash = p_token_hash AND i.accepted_at IS NULL AND i.revoked_at IS NULL
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'accept_invitation_at_signup: not a usable invitation' USING ERRCODE = 'OA001';
  END IF;
  PERFORM 1 FROM oaf.tenant_links l WHERE l.tenant_id = inv.tenant_id AND l.state = 'active';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'accept_invitation_at_signup: not a usable invitation' USING ERRCODE = 'OA001';
  END IF;
  IF inv.expires_at <= now() THEN
    RAISE EXCEPTION 'accept_invitation_at_signup: the invitation has expired'
      USING ERRCODE = 'OA002';
  END IF;
  IF usr.email_verified_at IS NULL OR lower(usr.email) <> lower(inv.email) THEN
    RAISE EXCEPTION 'accept_invitation_at_signup: another email address' USING ERRCODE = 'OA003';
  END IF;
  BEGIN
    WITH accepted AS (
      UPDATE m01_identity.invitations SET accepted_at = now()
       WHERE tenant_id = inv.tenant_id AND id = inv.id AND accepted_at IS NULL
      RETURNING tenant_id, role, team_ids
    ), member AS (
      INSERT INTO oaf.memberships (user_id, tenant_id, role)
      SELECT p_user, a.tenant_id, a.role FROM accepted a
      RETURNING id
    ), teams AS (
      INSERT INTO m01_identity.team_members (tenant_id, team_id, membership_id)
      SELECT a.tenant_id, t.team_id, m.id
        FROM accepted a, member m, unnest(a.team_ids) AS t(team_id)
    )
    SELECT m.id INTO new_id FROM member m;
  EXCEPTION
    WHEN foreign_key_violation OR unique_violation THEN
      RAISE EXCEPTION 'accept_invitation_at_signup: not a usable invitation'
        USING ERRCODE = 'OA001';
  END;
  IF new_id IS NULL THEN
    RAISE EXCEPTION 'accept_invitation_at_signup: not a usable invitation' USING ERRCODE = 'OA001';
  END IF;
  RETURN new_id;
END
$$"""

GRANTS = (
    f"REVOKE EXECUTE ON FUNCTION {LOGIN_MEMBERSHIPS} FROM PUBLIC",
    f"REVOKE EXECUTE ON FUNCTION {CHECK_INVITATION} FROM PUBLIC",
    f"REVOKE EXECUTE ON FUNCTION {ACCEPT_AT_SIGNUP} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {LOGIN_MEMBERSHIPS} TO oaf_auth",
    f"GRANT EXECUTE ON FUNCTION {CHECK_INVITATION} TO oaf_auth",
    f"GRANT EXECUTE ON FUNCTION {ACCEPT_AT_SIGNUP} TO oaf_auth",
    # M01 section 1's column lists for oaf_invitation_accept (ruled 2026-11-03, security check).
    f"REVOKE SELECT, UPDATE ON {SCHEMA}.invitations FROM {ACCEPT}",
    "GRANT SELECT (id, tenant_id, email, role, team_ids, token_hash, expires_at, accepted_at, "
    f"revoked_at), UPDATE (accepted_at) ON {SCHEMA}.invitations TO {ACCEPT}",
    f"REVOKE INSERT ON oaf.memberships, {SCHEMA}.team_members FROM {ACCEPT}",
    # INSERT (id) is A2's: its body names the id it inserts. A138 lets the default choose it.
    f"GRANT INSERT (id, user_id, tenant_id, role), SELECT (id) ON oaf.memberships TO {ACCEPT}",
    f"GRANT INSERT (tenant_id, team_id, membership_id) ON {SCHEMA}.team_members TO {ACCEPT}",
)

# A110 is owned by M1's membership-events role, so its grant is made as that owner, the same
# momentary way 0004 handed it over.
EVENTS_GRANT = (
    f"GRANT {EVENTS} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"SET ROLE {EVENTS}",
    f"GRANT EXECUTE ON FUNCTION {WRITE_EVENTS} TO {ACCEPT}",
    "RESET ROLE",
    f"REVOKE {EVENTS} FROM oaf_owner",
)

# Hand each definer to its owner: the baseline's momentary grant, taken back at once.
OWNERS = (
    f"GRANT {ACCEPT}, {MINTING} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {ACCEPT}, {MINTING}",
    f"ALTER FUNCTION {LOGIN_MEMBERSHIPS} OWNER TO {MINTING}",
    f"ALTER FUNCTION {CHECK_INVITATION} OWNER TO {ACCEPT}",
    f"ALTER FUNCTION {ACCEPT_AT_SIGNUP} OWNER TO {ACCEPT}",
    f"REVOKE CREATE ON SCHEMA oaf FROM {ACCEPT}, {MINTING}",
    f"REVOKE {ACCEPT}, {MINTING} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (
        *TABLES,
        LOGIN_MEMBERSHIPS_DEFINER,
        CHECK_INVITATION_DEFINER,
        ACCEPT_AT_SIGNUP_DEFINER,
        *GRANTS,
        *EVENTS_GRANT,
        *OWNERS,
    ):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
