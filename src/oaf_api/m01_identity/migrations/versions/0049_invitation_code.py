# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The invitation code for an install with no email delivery (OpenAgenticFramework/oaf-ui#28).

Without email an invited person can sign up but never receive the verification link, so the
account stays unverified and login answers ``auth.email_not_verified`` for good.
``createInvitation`` then also returns a one-time code, and ``confirmInvitationCode`` (``oaf-auth``)
verifies the email and accepts the invitation with it, as ``confirmEmailVerification`` does with
the link.

* ``invitations.code_hash``: the argon2id PHC string of the code, written by ``createInvitation``
  only when email delivery is not configured. NULL otherwise, and then no code exists. The check
  admits an argon2id string and nothing else: the code is 40 bits, and a plain digest of it would
  be reversible by anyone who can read the row.
* ``invitations.code_guesses``: how many times the code has been tried.
  ``oaf.take_invitation_code_guess`` counts a guess **before** the caller checks it, under the row
  lock, and answers nothing once five have been taken, so concurrent guesses cannot exceed five.
* ``oaf.take_invitation_code_guess(uuid, text)``: owned by ``oaf_invitation_accept``, the owner of
  A137 and A138, executable by ``oaf_auth`` alone, and refusing 42501 in its body unless
  ``session_user`` is ``oaf_auth``, as theirs do. Given the unverified user and the invitation token
  hash that user's own ``verify_email`` token carries, it answers the code hash only for a pending,
  unexpired invitation of an active tenant addressed to that user's email, with a code and fewer
  than five guesses taken, and takes one guess. Everything else answers NULL, one shape, so the
  service's single refusal is not refined by the database. It accepts nothing: acceptance is still
  A138's, in the verification's own transaction.

``oaf_invitation_accept`` gains ``SELECT (code_hash, code_guesses)`` and ``UPDATE (code_guesses)``
on ``invitations``, nothing more.
"""

from alembic import op

SCHEMA = "m01_identity"
ACCEPT = "oaf_invitation_accept"
TAKE_GUESS = "oaf.take_invitation_code_guess(uuid, text)"

revision = "0049_invitation_code"
down_revision = "0048_current_run_on_behalf_of"
branch_labels = None
depends_on = None

TABLES = (
    f"""ALTER TABLE {SCHEMA}.invitations
        ADD COLUMN code_hash text CHECK (code_hash LIKE '$argon2id$%'),
        ADD COLUMN code_guesses integer NOT NULL DEFAULT 0 CHECK (code_guesses >= 0)""",
)

TAKE_GUESS_DEFINER = """CREATE FUNCTION oaf.take_invitation_code_guess(p_user uuid,
                                                   p_token_hash text)
RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  usr record;
  inv record;
BEGIN
  IF session_user <> 'oaf_auth' THEN
    RAISE EXCEPTION 'take_invitation_code_guess: not the authentication service'
      USING ERRCODE = '42501';
  END IF;
  IF p_user IS NULL OR p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'take_invitation_code_guess: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT u.email, u.email_verified_at, u.disabled_at INTO usr
    FROM m01_identity.users u WHERE u.id = p_user;
  IF NOT FOUND OR usr.email_verified_at IS NOT NULL OR usr.disabled_at IS NOT NULL THEN
    RETURN NULL;
  END IF;
  SELECT i.tenant_id, i.id, i.email, i.code_hash INTO inv
    FROM m01_identity.invitations i
   WHERE i.token_hash = p_token_hash AND i.accepted_at IS NULL AND i.revoked_at IS NULL
     AND i.expires_at > now() AND i.code_hash IS NOT NULL AND i.code_guesses < 5
   FOR UPDATE;
  IF NOT FOUND OR lower(usr.email) <> lower(inv.email) THEN
    RETURN NULL;
  END IF;
  PERFORM 1 FROM oaf.tenant_links l WHERE l.tenant_id = inv.tenant_id AND l.state = 'active';
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;
  UPDATE m01_identity.invitations SET code_guesses = code_guesses + 1
   WHERE tenant_id = inv.tenant_id AND id = inv.id;
  RETURN inv.code_hash;
END
$$"""

GRANTS = (
    f"REVOKE EXECUTE ON FUNCTION {TAKE_GUESS} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {TAKE_GUESS} TO oaf_auth",
    f"GRANT SELECT (code_hash, code_guesses), UPDATE (code_guesses) "
    f"ON {SCHEMA}.invitations TO {ACCEPT}",
)

# Hand the definer to its owner: the baseline's momentary grant, taken back at once.
OWNERS = (
    f"GRANT {ACCEPT} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {ACCEPT}",
    f"ALTER FUNCTION {TAKE_GUESS} OWNER TO {ACCEPT}",
    f"REVOKE CREATE ON SCHEMA oaf FROM {ACCEPT}",
    f"REVOKE {ACCEPT} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*TABLES, TAKE_GUESS_DEFINER, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
