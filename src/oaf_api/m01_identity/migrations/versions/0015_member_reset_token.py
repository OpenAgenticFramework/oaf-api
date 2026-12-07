# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``m01_identity.issue_member_reset_token(uuid, text)``: the one definer behind
``createPasswordResetLink`` (M01 section 2, coordinator design ruling 2026-11-04, oaf-api#232).

A workspace's owner or admin has to be able to hand a member a password-reset link when email
delivery is not configured, which is the normal state of a fresh install, and where a locked-out
member otherwise has no way back in. The route runs as
``oaf_app``, and ``oaf_app`` can do none of what that decision needs: it holds no privilege on
``m01_identity.email_tokens`` to write the token, and it cannot read **any** of the three rows the
refusal turns on -- another tenant's memberships, ``m01_identity.operators`` or
``m01_identity.two_factor``. So the whole decision is one definer, and the three refusals it owns
are refusals no caller can make for itself.

**The order of the body matters and is the ruling's.** Credential kind, then the caller's own role,
then the target's membership, then the role gap, then what the target user *is*, and only then the
retirement of older resets and the write. Each earlier step is what makes the next one safe to
answer: the membership lookup is bounded to ``oaf.current_tenant()``, so an unknown id and another
tenant's are one answer (``auth.membership_not_found``) and the function never tells a caller that
a membership it cannot see exists. A **malformed** boundary id never reaches here -- the argument
is a ``uuid`` -- and the service answers it with that same code before it opens the call.

**Why ``auth.reset_link_not_allowed`` exists at all** (ruled 2026-11-03, M01 amendment 23).
``m01_identity.users`` is global: one account can be a member of several tenants, can be the
installation operator, and can have a second factor enrolled. A reset link is a bearer value that
sets a password, so handing one to an admin of *this* tenant would let them take an account this
tenant does not own alone -- or step past a second factor the user chose. The three checks are one
refusal because they are one rule: the target account must belong to this tenant and to nothing
else.

**The rule is checked when the link is minted, and the link outlives the check by 24 hours.** The
row this writes is an ordinary ``password_reset`` row, indistinguishable from one
``requestPasswordReset`` wrote, and ``confirmPasswordReset`` re-reads none of the three conditions
-- so a target who joins a second tenant, becomes the operator or enrols a second factor **after**
the link was handed out can still have their password set with it. Nothing here closes that: a
re-check at redemption would need the row to record that an admin minted it, which is a column and
a change to an operation this ticket does not own. Stated rather than left implicit, because "the
target account must belong to this tenant and to nothing else" reads as an invariant and is a
precondition. The expiry is the ruling's 24 hours either way.

**The owner, ``oaf_reset_link``** (``NOLOGIN``, and ``NOBYPASSRLS``: every table the body touches
carries no row-level security). Its grants are the body's reads and its one write, column by column
where a column list says anything: ``SELECT (id, email)`` on ``users`` -- never ``password_hash``,
never ``disabled_at`` -- ``SELECT (user_id)`` on ``operators``, ``SELECT (user_id, enrolled_at)`` on
``two_factor``, and on ``email_tokens`` ``INSERT``, ``DELETE`` and ``SELECT (user_id, purpose,
used_at)``. It holds no ``SELECT`` on ``email_tokens.hash``, so it can write a hash and cannot read
one back. The ``DELETE`` is for one statement: before the insert, the body deletes the target's
unused ``password_reset`` tokens -- whichever path wrote them -- because M01 amendment 24 makes a
new token of a purpose delete the older unused ones, and a link handed out by an admin is that
purpose's newest token. The three column reads are what that statement's ``WHERE`` needs; Postgres
refuses a ``DELETE ... WHERE`` on columns the role cannot select.

Its ``USAGE`` on ``oaf``, its ``EXECUTE`` on the three context functions and its ``SELECT`` on
``oaf.memberships`` are ``oaf/0014_reset_link_grants``'s, the chain that owns those objects.

**``EXECUTE`` to ``oaf_app`` only**, revoked from ``PUBLIC``.

**A role this function does not know is refused, not compared.** ``array_position`` answers NULL
for a role outside the order, and ``NULL >= NULL`` is NULL, so a comparison alone would leave the
``IF`` unfired and the gap unchecked -- the shape of a guard whose failure mode is silence. Nothing
can produce such a role today (``oaf.memberships.role`` carries the five values as a ``CHECK``), and
it is written closed because the day that constraint changes is not the day anybody will re-read
this.

**The expiry is the database clock's**, ``now() + interval '24 hours'``, the same as the tokens
``requestPasswordReset`` writes -- not the API process's clock, and not an argument.

**Only the hash crosses this boundary.** The service generates the raw token and passes
``sha256(token)``; the raw value is never an argument, never stored and never logged. What comes
back is the new row's id, so the service can send under ``mail:<email_token_id>`` (M01 section 2,
the mail key ``AccountService`` uses for the self-service reset). The id is generated in the body
rather than read back with ``RETURNING``, which would need ``SELECT (id)`` for nothing.

The definer is one plain string literal, not an f-string, because the guard reads its expected body
out of this file's text.
"""

from alembic import op

from oaf_api.db.guard.manifest import RESET_LINK

SCHEMA = "m01_identity"
SIGNATURE = "m01_identity.issue_member_reset_token(uuid, text)"

revision = "0015_member_reset_token"
down_revision = "0013_keys_and_operator"
branch_labels = None
depends_on = None

# Every column reference a query **evaluates** is qualified: ``RETURNS TABLE`` declares
# ``email_token_id``, ``user_id``, ``email`` and ``expires_at`` as plpgsql variables, so an
# unqualified column of any of those names would be a variable conflict rather than the column --
# which is why the ``DELETE``'s predicates are written ``t.user_id`` and not ``user_id``. The expiry
# and the id are taken into variables before the insert for the same reason. The one place that is
# deliberately unqualified is the ``INSERT``'s target column list, which names two of those four:
# plpgsql substitutes nothing there, because that list is a set of column names and never an
# expression.
DEFINER = """CREATE FUNCTION m01_identity.issue_member_reset_token(
    p_membership_id uuid, p_token_hash text)
RETURNS TABLE (email_token_id uuid, user_id uuid, email text, expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  rank_order text[] := ARRAY['viewer', 'operator', 'builder', 'admin', 'owner'];
  caller_tenant uuid;
  caller_role text;
  target_user uuid;
  target_role text;
  token_expires timestamptz;
  token_id uuid;
BEGIN
  IF oaf.current_credential_kind() IS DISTINCT FROM 'session' THEN
    RAISE EXCEPTION 'issue_member_reset_token: not a session credential'
      USING ERRCODE = '42501';
  END IF;
  IF p_membership_id IS NULL OR p_token_hash IS NULL
     OR p_token_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'issue_member_reset_token: invalid argument' USING ERRCODE = '22023';
  END IF;
  caller_tenant := oaf.current_tenant();
  SELECT m.role INTO caller_role
    FROM oaf.memberships m
   WHERE m.tenant_id = caller_tenant AND m.user_id = oaf.current_subject();
  IF caller_role IS NULL OR caller_role NOT IN ('admin', 'owner') THEN
    RAISE EXCEPTION 'auth.forbidden' USING ERRCODE = 'P0001';
  END IF;
  SELECT m.user_id, m.role INTO target_user, target_role
    FROM oaf.memberships m
   WHERE m.id = p_membership_id AND m.tenant_id = caller_tenant;
  IF target_user IS NULL THEN
    RAISE EXCEPTION 'auth.membership_not_found' USING ERRCODE = 'P0001';
  END IF;
  IF array_position(rank_order, caller_role) IS NULL
     OR array_position(rank_order, target_role) IS NULL
     OR array_position(rank_order, target_role) >= array_position(rank_order, caller_role) THEN
    RAISE EXCEPTION 'auth.role_too_high' USING ERRCODE = 'P0001';
  END IF;
  IF EXISTS (SELECT 1 FROM oaf.memberships m
              WHERE m.user_id = target_user AND m.tenant_id <> caller_tenant)
     OR EXISTS (SELECT 1 FROM m01_identity.operators o WHERE o.user_id = target_user)
     OR EXISTS (SELECT 1 FROM m01_identity.two_factor f
                 WHERE f.user_id = target_user AND f.enrolled_at IS NOT NULL) THEN
    RAISE EXCEPTION 'auth.reset_link_not_allowed' USING ERRCODE = 'P0001';
  END IF;
  DELETE FROM m01_identity.email_tokens t
   WHERE t.user_id = target_user AND t.purpose = 'password_reset' AND t.used_at IS NULL;
  token_expires := now() + interval '24 hours';
  token_id := gen_random_uuid();
  INSERT INTO m01_identity.email_tokens (id, hash, user_id, purpose, expires_at)
  VALUES (token_id, p_token_hash, target_user, 'password_reset', token_expires);
  RETURN QUERY
    SELECT token_id, u.id, u.email, token_expires
      FROM m01_identity.users u
     WHERE u.id = target_user;
END
$$"""

GRANTS = (
    f"REVOKE EXECUTE ON FUNCTION {SIGNATURE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {SIGNATURE} TO oaf_app",
    # What the body needs, column by column, and nothing else.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {RESET_LINK}",
    f"GRANT SELECT (id, email) ON {SCHEMA}.users TO {RESET_LINK}",
    f"GRANT SELECT (user_id) ON {SCHEMA}.operators TO {RESET_LINK}",
    f"GRANT SELECT (user_id, enrolled_at) ON {SCHEMA}.two_factor TO {RESET_LINK}",
    f"GRANT INSERT ON {SCHEMA}.email_tokens TO {RESET_LINK}",
    # The retirement of the target's older unused resets (M01 amendment 24). DELETE is a
    # table privilege, so what narrows it is the body's one statement; the three columns are the
    # ones its WHERE reads, and Postgres asks SELECT of every column a WHERE names. Never ``hash``.
    f"GRANT SELECT (user_id, purpose, used_at), DELETE ON {SCHEMA}.email_tokens TO {RESET_LINK}",
)

# Hand the definer to its owner: the baseline's momentary grant, taken back at once.
OWNERS = (
    f"GRANT {RESET_LINK} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {RESET_LINK}",
    f"ALTER FUNCTION {SIGNATURE} OWNER TO {RESET_LINK}",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {RESET_LINK}",
    f"REVOKE {RESET_LINK} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (DEFINER, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
