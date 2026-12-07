# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A131 and A132: the first admin's rows, and the operator's recovery (oaf-api#242).

Parent ``0018_sign_in_provider`` (oaf-api#270), which landed first and which this revision was
re-parented onto: the coordinator's brief said whichever lands second re-parents, and this one did.
The companion revisions are ``oaf/0017_setup_writer_grants`` (what this owner reads of the
authority schema) and M17's ``0003_setup_token_purpose`` (A135, and this owner's ``EXECUTE`` on
A32).

It also replaces A136 ``oaf.login_memberships`` in place, so the first workspace reads
``setting_up`` while its deferred tenant key is pending (coordinator ruling on oaf-api#277: the
first workspace is keyed by M3's key worker once the master key exists, as a signed-up one is).

M01 section 2, ``SetupHooks``; contract M17 sections 2c and 3. Both functions exist because
**no application role can write any of these rows**: ``m01_identity.users``, ``operators``,
``login_methods``, ``login_attempts``, ``two_factor``, ``refresh_tokens`` and
``second_factor_attempts`` are granted to ``oaf_auth`` alone, and the two operations that need them
are served by the API, as ``oaf_app`` (contract M17 section 3 -- the setup link is accepted at
``/v1/setup/...`` and nowhere else). So the writes are definers, owned by ``oaf_setup_writer``,
whose whole authority is the column grants below and three ``EXECUTE``s.

**A131 is handed the user id and generates nothing.** Contract M17 section 3 composes
``createFirstAdmin`` as A131 and M2's ``create_personal_tenant(name, language, user, setup
token)`` in **one** transaction, and that argument list takes the user -- so the id exists before
either call and the route is what mints it. That is safe here for one reason and it is checked, not
assumed: A131 refuses unless **no user exists at all**, and it admits the membership it answers
only if that membership's tenant carries a ``create`` row **of this transaction**, by ``setup``,
whose ``owner_user_id`` is the same id. A caller cannot therefore point A131 at an existing
workspace, nor use the id to make the first admin the owner of somebody else's tenant: the only
tenant it will accept is the one the same transaction just created for that id.

**The lock comes before the link is checked, not after.** A131 takes an advisory lock keyed on the
presented hash (namespace 3, the namespace ``accounts.py`` reserved for it) and *then* asks A135,
so the answer it acts on is a committed answer no other transaction can change while this one
holds the lock. The order round the other way leaves a window: the check passes, a concurrent
transaction spends the link and commits, and this one wakes up and writes under a link that is
gone. Locking on the **presented** hash rather than on the row is what makes that affordable -- a
caller presenting a wrong or malformed hash queues on a key no legitimate caller uses, so nothing
queues behind a guess. A malformed hash is refused before the lock, because ``hashtext(NULL)`` is
``NULL`` and a lock on ``NULL`` is no lock at all.

**Refused once any user exists, not once an operator exists** (ruled 2026-10-31). A sign-up that
reached the install before the first admin is enough: ``auth.setup_already_done``. That check is
under the lock too, so two requests presenting the same link serialise and the second sees the
first's user rather than both passing an unlocked read.

**A132 consumes the recovery link itself** (ruled 2026-11-03, security check), which is why the
route does not and why this owner holds ``EXECUTE`` on A32. **It consumes before it looks the
address up, and an unknown address still spends the link** (ruled on oaf-api#277, 2026-11-05). A
``RAISE`` would roll the consume back -- plpgsql has no autonomous transaction -- so an address
that names no live operator is answered by returning ``NULL`` instead, the transaction commits with
the link spent and nothing else written, and ``first_admin.py`` answers ``auth.user_not_found``
after the commit. So one recovery link answers "is this the operator's address" once, not once per
guess. A malformed field, an invalid link, and a link printed while setup is still open (A135 for
``recovery`` requires ``completed_at``) are refused before anything is consumed.

**What a recovery resets, and what it takes before it does**: the user lock and every one of this
user's refresh-family locks first (``SessionService``'s own protocol and its order), then the
password, every ``session`` credential (A11, the one place that statement lives), every refresh
family, every pending second step, the two-factor enrolment, and **every unused login handoff** --
a 60-second handoff minted before the reset would otherwise still mint a session afterwards, and
with the enrolment now gone it would mint one with no second factor at all. Then one handoff row of
its own, as A131 writes.

**Neither body asks ``oaf.current_credential_kind()``.** It would be a fourth ``EXECUTE`` for a
question that decides nothing here: an attacker holding a session still needs the link, and on the
first-admin path M2's own step 0 refuses a presented credential inside the same transaction, which
is the wall for it. Said rather than left as an omission a reader has to notice.

**No secret or hash is logged, returned or put in a message.** Both bodies take hashes and answer
ids; every refusal names the function or the contract's code and nothing about the caller.
"""

from alembic import op

from oaf_api.db.guard.manifest import SETUP_WRITER

revision = "0019_first_admin_rows"
down_revision = "0018_sign_in_provider"
branch_labels = None
depends_on = None

SCHEMA = "m01_identity"

# A131. ``oaf.check_setup_token(text, text)`` is A135, created by M17's own 0003 -- a later
# module in the migrate order, which plpgsql binds at call time (``db/module_edges.py`` names this
# edge). Until that revision has run a presented hash fails for want of the function, which is the
# refusing direction.
CREATE_FIRST_ADMIN = """CREATE FUNCTION oaf.create_first_admin_rows(p_user uuid, p_email text,
                                               p_name text, p_language text,
                                               p_password_hash text, p_verifier_hash text,
                                               p_handoff_hash text, p_token_hash text)
RETURNS TABLE (user_id uuid, membership_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  owner_membership uuid;
  stamped timestamptz := clock_timestamp();
BEGIN
  IF session_user <> 'oaf_app' THEN
    RAISE EXCEPTION 'create_first_admin_rows: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'setup.token_invalid' USING ERRCODE = 'P0001';
  END IF;
  PERFORM pg_advisory_xact_lock(3, hashtext(p_token_hash));
  IF NOT COALESCE(oaf.check_setup_token(p_token_hash, 'first_run'), false) THEN
    RAISE EXCEPTION 'setup.token_invalid' USING ERRCODE = 'P0001';
  END IF;
  IF p_user IS NULL OR p_email IS NULL OR length(p_email) = 0
     OR p_name IS NULL OR length(p_name) = 0
     OR p_language IS NULL OR p_language NOT IN ('en', 'es')
     OR p_password_hash IS NULL OR length(p_password_hash) = 0
     OR p_verifier_hash IS NULL OR p_verifier_hash !~ '^[0-9a-f]{64}$'
     OR p_handoff_hash IS NULL OR p_handoff_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  IF EXISTS (SELECT 1 FROM m01_identity.users) THEN
    RAISE EXCEPTION 'auth.setup_already_done' USING ERRCODE = 'P0001';
  END IF;
  SELECT m.id INTO owner_membership
    FROM oaf.memberships AS m
   WHERE m.user_id = p_user
     AND m.role = 'owner'
     AND EXISTS (SELECT 1 FROM oaf.lifecycle_ops AS o
                  WHERE o.target_tenant_id = m.tenant_id
                    AND o.op = 'create'
                    AND o."by" = 'setup'
                    AND o.owner_user_id = p_user
                    AND o.txid = pg_current_xact_id());
  IF owner_membership IS NULL THEN
    RAISE EXCEPTION 'create_first_admin_rows: no first workspace in this transaction'
      USING ERRCODE = '42501';
  END IF;
  INSERT INTO m01_identity.users (id, email, name, language, password_hash, email_verified_at)
  VALUES (p_user, p_email, p_name, p_language, p_password_hash, stamped);
  INSERT INTO m01_identity.operators (user_id) VALUES (p_user);
  INSERT INTO m01_identity.login_methods (user_id, provider, subject)
  VALUES (p_user, 'password', lower(p_email));
  INSERT INTO m01_identity.login_attempts (verifier_hash, provider, state, user_id,
                                           handoff_code_hash, handoff_issued_at)
  VALUES (p_verifier_hash, 'password', CAST(gen_random_uuid() AS text), p_user, p_handoff_hash,
          stamped);
  RETURN QUERY SELECT p_user, owner_membership;
END
$$"""

# A132. Order matters twice here.
#
# **The revocation boundary is a lock, not a statement order.** The user lock (namespace 1) and
# then every one of this user's refresh-family locks (namespace 2, in ascending key order) are
# taken *before* anything is revoked -- the protocol ``SessionService.logout_everywhere`` and
# ``revoke_user`` already keep, and the order they keep it in. Without the user lock a login that
# has inserted its family and session but not committed is invisible to this transaction, which
# then commits the reset and lets that login commit a live session minted with the **old**
# password. Taking the same locks the login takes makes this transaction wait for it and then see
# its rows.
#
# **The link is spent before the address is looked up, and an unknown address does not roll that
# back.** Ruled on oaf-api#277 (2026-11-05): a recovery link is good for one attempt, whatever the
# answer, so it cannot be replayed against address after address to learn which one is the
# operator. A ``RAISE`` would undo the consume with everything else -- plpgsql has no autonomous
# transaction -- so an unknown or disabled address is answered by **returning NULL**, which lets the
# transaction commit with the link spent and nothing else written; ``first_admin.py`` turns the
# NULL into ``auth.user_not_found`` after the commit. A malformed argument is still refused before
# anything is consumed, so a caller's own typing mistake in a field costs nothing.
#
# **Recovery only once setup is finished** (contract M17 section 1). A135 for ``recovery`` now
# requires ``completed_at``, so a recovery-purpose link minted while setup is still open -- which
# ``setup-link`` never does, but a hand-edited row could -- is ``setup.token_invalid`` here rather
# than trusted to the command's rule. Asked before the consume, because the finish is permanent:
# nothing can make a finished install open again between the two statements.
RESET_OPERATOR = """CREATE FUNCTION oaf.reset_operator_rows(p_email text, p_password_hash text,
                                           p_verifier_hash text, p_handoff_hash text,
                                           p_token_hash text)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  operator_user uuid;
  family record;
  stamped timestamptz := clock_timestamp();
BEGIN
  IF session_user <> 'oaf_app' THEN
    RAISE EXCEPTION 'reset_operator_rows: caller not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_email IS NULL OR length(p_email) = 0
     OR p_password_hash IS NULL OR length(p_password_hash) = 0
     OR p_verifier_hash IS NULL OR p_verifier_hash !~ '^[0-9a-f]{64}$'
     OR p_handoff_hash IS NULL OR p_handoff_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  IF p_token_hash IS NULL OR p_token_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'setup.token_invalid' USING ERRCODE = 'P0001';
  END IF;
  IF NOT COALESCE(oaf.check_setup_token(p_token_hash, 'recovery'), false)
     OR NOT COALESCE(oaf.consume_setup_token(p_token_hash, 'recovery'), false) THEN
    RAISE EXCEPTION 'setup.token_invalid' USING ERRCODE = 'P0001';
  END IF;
  SELECT u.id INTO operator_user
    FROM m01_identity.users AS u
    JOIN m01_identity.operators AS o ON o.user_id = u.id
   WHERE lower(u.email) = lower(p_email)
     AND u.disabled_at IS NULL;
  IF operator_user IS NULL THEN
    RETURN NULL;
  END IF;
  PERFORM pg_advisory_xact_lock(1, hashtext(CAST(operator_user AS text)));
  FOR family IN SELECT DISTINCT hashtext(CAST(r.family_id AS text)) AS lock_key
                  FROM m01_identity.refresh_tokens AS r
                 WHERE r.user_id = operator_user
                 ORDER BY 1
  LOOP
    PERFORM pg_advisory_xact_lock(2, family.lock_key);
  END LOOP;
  UPDATE m01_identity.users SET password_hash = p_password_hash WHERE id = operator_user;
  PERFORM oaf.revoke_all_sessions(operator_user);
  UPDATE m01_identity.refresh_tokens SET revoked = true
   WHERE user_id = operator_user AND NOT revoked;
  UPDATE m01_identity.second_factor_attempts SET consumed_at = stamped
   WHERE user_id = operator_user AND consumed_at IS NULL;
  DELETE FROM m01_identity.two_factor WHERE user_id = operator_user;
  UPDATE m01_identity.login_attempts SET handoff_used_at = stamped
   WHERE user_id = operator_user AND handoff_used_at IS NULL;
  INSERT INTO m01_identity.login_attempts (verifier_hash, provider, state, user_id,
                                           handoff_code_hash, handoff_issued_at)
  VALUES (p_verifier_hash, 'password', CAST(gen_random_uuid() AS text), operator_user,
          p_handoff_hash, stamped);
  RETURN operator_user;
END
$$"""

# A136, 0010's body with one change: a tenant whose ``create`` row is ``by = 'setup'`` and still
# ``pending_key`` is ``setting_up`` too. The first workspace's tenant key is deferred until the
# master key exists (coordinator ruling on oaf-api#277, M2's ``0019_first_key_deferred``),
# so a password login in that window lists it as a signed-up workspace in the same state is listed,
# rather than as ``active`` with no key. Replaced in place by its owner, ``oaf_minting``.
LOGIN_MEMBERSHIPS = """CREATE OR REPLACE FUNCTION oaf.login_memberships(p_user uuid)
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
                     AND o."by" IN ('signup', 'setup')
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

A131 = "oaf.create_first_admin_rows(uuid, text, text, text, text, text, text, text)"
A132 = "oaf.reset_operator_rows(text, text, text, text, text)"

# Every grant is by column where a column list says anything. ``oaf_setup_writer`` reads no hash of
# any kind: not a password hash (``users.password_hash`` is ``INSERT`` and ``UPDATE`` and never
# ``SELECT``), not a refresh token's, not a credential's -- ``oaf.credentials`` is reached only
# through A11, whose body is where that revocation lives. ``DELETE`` has no column form in
# Postgres, so ``two_factor`` is the one table-wide write, on a table whose rows are exactly the
# enrolment a recovery is required to remove.
AS_OWNER = (
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {SETUP_WRITER}",
    f"GRANT SELECT (id, email, disabled_at), "
    f"INSERT (id, email, name, language, password_hash, email_verified_at), "
    f"UPDATE (password_hash) ON {SCHEMA}.users TO {SETUP_WRITER}",
    f"GRANT SELECT (user_id), INSERT (user_id) ON {SCHEMA}.operators TO {SETUP_WRITER}",
    f"GRANT INSERT (user_id, provider, subject) ON {SCHEMA}.login_methods TO {SETUP_WRITER}",
    f"GRANT SELECT (user_id, handoff_used_at), "
    f"INSERT (verifier_hash, provider, state, user_id, handoff_code_hash, handoff_issued_at), "
    f"UPDATE (handoff_used_at) ON {SCHEMA}.login_attempts TO {SETUP_WRITER}",
    f"GRANT SELECT (user_id, family_id, revoked), UPDATE (revoked) "
    f"ON {SCHEMA}.refresh_tokens TO {SETUP_WRITER}",
    f"GRANT SELECT (user_id, consumed_at), UPDATE (consumed_at) "
    f"ON {SCHEMA}.second_factor_attempts TO {SETUP_WRITER}",
    f"GRANT SELECT (user_id), DELETE ON {SCHEMA}.two_factor TO {SETUP_WRITER}",
    # A11 (``oaf.revoke_all_sessions``) is this chain's function, so its EXECUTE is granted here:
    # a pin's ``executable_by`` is compared exactly at every module's pass of the guard, so a
    # grant made from another chain fails that chain's pass on the way
    # (``oaf/0009_egress_writer_grants``). A32's and A135's go in M17's chain for the same reason.
    f"GRANT EXECUTE ON FUNCTION oaf.revoke_all_sessions(uuid) TO {SETUP_WRITER}",
)

# The momentary grant (oaf-api#21): ``oaf_owner`` holds ADMIN OPTION on this owner role, takes SET
# for the two definitions and gives it back, with CREATE on the authority schema for the same
# moment. Postgres 16 lets a non-superuser hand an object only to a role it can SET ROLE to.
AS_SETUP_WRITER = (
    f"GRANT {SETUP_WRITER} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {SETUP_WRITER}",
    f"SET ROLE {SETUP_WRITER}",
    CREATE_FIRST_ADMIN,
    RESET_OPERATOR,
    f"REVOKE EXECUTE ON FUNCTION {A131} FROM PUBLIC",
    f"REVOKE EXECUTE ON FUNCTION {A132} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {A131} TO oaf_app",
    f"GRANT EXECUTE ON FUNCTION {A132} TO oaf_app",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {SETUP_WRITER}",
    f"REVOKE {SETUP_WRITER} FROM oaf_owner",
)

# The same momentary grant for A136's owner.
AS_MINTING = (
    "GRANT oaf_minting TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_minting",
    "SET ROLE oaf_minting",
    LOGIN_MEMBERSHIPS,
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_minting",
    "REVOKE oaf_minting FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*AS_OWNER, *AS_SETUP_WRITER, *AS_MINTING):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
