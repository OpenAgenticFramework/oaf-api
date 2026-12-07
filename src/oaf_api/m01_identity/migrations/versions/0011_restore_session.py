# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A24 ``oaf.mint_restore_session`` answers which of its checks refused, and
``oaf.current_credential_is_restore()`` tells M1 a restore session from any other (oaf-api#210).

**The predicate.** A restore session is admitted only to ``restoreCurrentTenant`` and reads (M01
section 3), whatever its tenant's state: after a successful restore the tenant is active again and
the session would otherwise pass ``authorize`` as an owner's for the rest of its 15 minutes.
``authorize`` and M1's own writes ask this, true only for the live ``session`` row in scope whose
``auth_method`` is ``restore``. Owner ``oaf_operator_check``, which already holds ``SELECT`` on
``oaf.credentials`` for ``oaf.current_credential_is_operator()``; ``EXECUTE`` to ``oaf_app`` only.

``createRestoreSession`` (M01 section 3) lists one code per refusal: ``auth.membership_not_found``,
``auth.restore_not_allowed`` (not an owner), ``tenant.invalid_state`` (not deleted) and
``tenant.grace_expired``. ``0002_authority_definers`` shipped A24 with one ``42501`` for all four,
and ``oaf_auth`` holds no read of ``oaf.memberships`` or ``oaf.tenant_links`` to tell them apart
itself, so the route could only have guessed. The body now raises each code as ``P0001`` with the
code as its message, the shape A63 already uses.

**The order of the checks is the oracle boundary.** The membership must be the user's before
anything else about it is answered, so another user's membership id -- an owner's or not, deleted
or not -- answers exactly as an id that names nothing. Only then the role, then the state, then the
grace. ``oaf_auth`` is trusted for the user id, as it is for ``oaf.mint_session``: it reads the user
from the refresh family the cookie names.

**After a successful restore none is issued**: A63 sets the authority link back to ``active`` (or
``suspended``), which is ``tenant.invalid_state`` here. After ``purge_after`` it is
``tenant.grace_expired``, and once the grace-end purge has run the membership is gone, which is
``auth.membership_not_found``.

**Unchanged:** the signature, the 15-minute lifetime, ``auth_method = 'restore'``, the
``22023`` on a malformed argument and the ``23505`` on a hash that already exists. The family
argument M01 section 2 adds, and the column that stores it, are oaf-api#158's revision, which
replaces this function under its new signature.

Replaced in place (``CREATE OR REPLACE``), so its owner ``oaf_minting``, its ``EXECUTE`` grant to
``oaf_auth`` and its configuration stay as ``0002`` set them. Only the owner may replace a function,
so ``oaf_owner`` acts as ``oaf_minting`` for this one statement under the momentary grant
(oaf-api#21) and gives it back at once. The guard pins the body to this file; before this revision
it accepts ``0002``'s (``DefinerPin.replaces``), which is what a database upgraded from v0.1.0 holds
at the passes before this chain runs.
"""

from alembic import op

revision = "0011_restore_session"
down_revision = "0010_signup_and_password_login"
branch_labels = None
depends_on = None

# A24 (rulings R16, R21): the owner's login to undo a deletion. Each refusal names its code.
MINT_RESTORE_SESSION = """CREATE OR REPLACE FUNCTION oaf.mint_restore_session(p_user uuid,
    p_hash text, p_membership uuid)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
  member_role text;
  link_state text;
  grace_end timestamptz;
  new_id uuid;
BEGIN
  IF p_user IS NULL OR p_membership IS NULL
     OR p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'mint_restore_session: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT m.tenant_id, m.role INTO target, member_role
    FROM oaf.memberships m
   WHERE m.id = p_membership AND m.user_id = p_user;
  IF target IS NULL THEN
    RAISE EXCEPTION 'auth.membership_not_found' USING ERRCODE = 'P0001';
  END IF;
  IF member_role IS DISTINCT FROM 'owner' THEN
    RAISE EXCEPTION 'auth.restore_not_allowed' USING ERRCODE = 'P0001';
  END IF;
  SELECT l.state, l.purge_after INTO link_state, grace_end
    FROM oaf.tenant_links l WHERE l.tenant_id = target;
  IF link_state IS DISTINCT FROM 'deleted' THEN
    RAISE EXCEPTION 'tenant.invalid_state' USING ERRCODE = 'P0001';
  END IF;
  IF grace_end IS NULL OR grace_end <= now() THEN
    RAISE EXCEPTION 'tenant.grace_expired' USING ERRCODE = 'P0001';
  END IF;
  new_id := gen_random_uuid();
  BEGIN
    INSERT INTO oaf.credentials (hash, credential_id, tenant_id, kind, subject_id, auth_time,
                                 auth_method, expires_at)
    VALUES (p_hash, new_id, target, 'session', p_user, now(), 'restore',
            now() + interval '15 minutes');
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'mint_restore_session: that credential already exists'
      USING ERRCODE = '23505';
  END;
  RETURN new_id;
END
$$"""

# The credential in scope is a restore session. ``oaf_app`` cannot read ``auth_method`` (it holds
# no privilege on oaf.credentials), and without this M1 can only infer a restore session from its
# tenant's state -- which stops being true the moment the restore succeeds, leaving a 15-minute
# owner session minted by the restore flow. Owned by the role that already reads oaf.credentials
# for the operator check, so no grant on any table is added.
IS_RESTORE = """CREATE FUNCTION oaf.current_credential_is_restore() RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN EXISTS (
    SELECT 1
      FROM oaf.credentials c
     WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
       AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
       AND NOT c.revoked
       AND (c.expires_at IS NULL OR c.expires_at > now())
       AND c.kind = 'session'
       AND c.auth_method = 'restore');
END
$$"""

STATEMENTS = (
    "GRANT oaf_minting, oaf_operator_check TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_minting, oaf_operator_check",
    "SET ROLE oaf_minting",
    MINT_RESTORE_SESSION,
    "RESET ROLE",
    "SET ROLE oaf_operator_check",
    IS_RESTORE,
    "REVOKE EXECUTE ON FUNCTION oaf.current_credential_is_restore() FROM PUBLIC",
    "GRANT EXECUTE ON FUNCTION oaf.current_credential_is_restore() TO oaf_app",
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_minting, oaf_operator_check",
    "REVOKE oaf_minting, oaf_operator_check FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
