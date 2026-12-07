# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Refresh families reach their access tokens: the grace counter, the family-aware minting
definers, and A127 and A128 (oaf-api#158; M01 sections 1, 2 and 7, *Amendments (2026-11-03,
run-ahead)* items 4 to 8).

Parent ``0011_restore_session``, the chain's single head when this was cut (computed from every
script's ``revision`` and ``down_revision``; no manifest pin named ``0012``). It needs
``oaf/0011_session_refresh_family`` (the ``oaf.credentials.refresh_family_id`` column), which the
``oaf`` chain runs first on every upgrade; no ``depends_on``, for the reason that revision gives.

**What a reuse now does.** Before this revision a reuse outside the grace, and a second hit inside
it, could revoke a family's refresh tokens and nothing else: ``oaf.credentials`` did not record the
family, ``oaf.mint_session`` took none, and the only session revoke ``oaf_auth`` could execute was
every session of the user. So the theft signal fired and the thief kept every access token the
family had issued. Now each ``session`` row carries its family, and A127 revokes them by it in the
transaction that revokes the family's refresh tokens.

* ``m01_identity.refresh_tokens.grace_hits integer NOT NULL DEFAULT 0 CHECK (grace_hits >= 0)``,
  per token: how many times this token has been presented while superseded and inside the
  10-second grace. ``oaf-auth`` reads and increments it under the family lock
  (``pg_advisory_xact_lock(2, hashtext(family_id))``, then the token row ``FOR UPDATE``), so two
  concurrent presentations of one token cannot both be a first hit.
* ``oaf.mint_session(p_user, p_hash, p_tenant, p_family, p_auth_time, p_auth_method)`` **replaces**
  ``oaf.mint_session(uuid, text, uuid)``, which is dropped here: two signatures side by side would
  leave the family-less form callable, and a caller of it would silently opt out of family
  revocation. Every argument is required and none has a DEFAULT, for the same reason. A NULL
  argument raises 22023, and so does a ``p_family`` that is not the ``family_id`` of an
  **unrevoked** ``m01_identity.refresh_tokens`` row of ``p_user``: a fully revoked family can mint
  nothing more, so a caller that raced a revocation cannot add a live access token behind it. It
  writes the family, ``auth_time`` and ``auth_method`` it is given -- the family's, copied from
  the lock-held refresh row, never reset by a refresh. Owner (``oaf_minting``), executor
  (``oaf_auth`` only), the membership check, the 15-minute lifetime and the duplicate-hash refusal
  are unchanged.
* ``oaf.mint_restore_session(p_user, p_hash, p_membership, p_family)`` **replaces** the
  three-argument A24, dropped here likewise: a restore session carries the family of the cookie it
  was minted with, so a reuse, a second grace hit or a logout reaches it too (M01 section 1). The
  family is checked exactly as ``mint_session`` checks it, before the membership is looked at, so it
  adds nothing to what the refusals tell about another user's membership. Every refusal of
  ``0011_restore_session`` is kept, in the same order.
* The minting role gains ``USAGE`` on this schema and ``SELECT (family_id, user_id, revoked)`` on
  ``refresh_tokens``, for the family check and nothing else (M01 section 2 names the first two;
  ``revoked`` is read because a fully revoked family must mint nothing more).
* **A127** ``oaf.revoke_session_family(uuid)`` and **A128** ``oaf.revoke_session(text)``: owner
  ``oaf_owner``, which owns ``oaf.credentials``; ``EXECUTE`` to ``oaf_auth`` only. A127 revokes
  every ``session`` row of one family and returns the count; A128 revokes the one ``session`` row
  with a hash and never any other kind, and never raises on a well-formed hash.

**Both replacements are drop-and-create**, not ``CREATE OR REPLACE``: a new argument list is a new
function. The guard pins the old signatures until this revision has run (``DefinerPin.dropped_by``)
and requires them absent after, so a database upgraded from v0.1.0 passes the ``oaf`` chain's guard
with the old forms still in place. Only the owner may drop or create in its name, so ``oaf_owner``
acts as ``oaf_minting`` under the momentary grant (oaf-api#21) and gives it back at once.

Worker rulings (not security properties; recorded here, the spec leaves them open):

* **A128's return value for an already-revoked session is true.** "Revokes the one session row
  with that hash" reads as "is that hash a session, revoked now": the answer is the same whether
  this call or an earlier one revoked it, and ``logout`` ignores it either way. Unknown and
  non-session hashes are false, as ruled.
* **The family check's message names no row.** ``mint_session: not a live refresh family of that
  user``, 22023, the class the contract gives; the family id is not a bearer value but is not
  quoted either.
* **``auth_method`` is not validated against a list here.** The contract names no list for this
  column, and ``oaf_auth`` is trusted for it as it is for the user id; the restore predicate reads
  ``restore`` from it, which narrows a session and never widens one.
"""

from alembic import op

SCHEMA = "m01_identity"
MINTING = "oaf_minting"

revision = "0012_refresh_families"
down_revision = "0011_restore_session"
branch_labels = None
depends_on = None

TABLES = (
    f"ALTER TABLE {SCHEMA}.refresh_tokens "
    "ADD COLUMN grace_hits integer NOT NULL DEFAULT 0 CHECK (grace_hits >= 0)",
)

# The family check of both minting definers, and nothing else.
MINTING_GRANTS = (
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {MINTING}",
    f"GRANT SELECT (family_id, user_id, revoked) ON {SCHEMA}.refresh_tokens TO {MINTING}",
)

# The session minting step: the user id is trusted, the tenant is checked, the family must be the
# user's. Every argument required, none defaulted (M01 section 2).
MINT_SESSION = """CREATE FUNCTION oaf.mint_session(p_user uuid, p_hash text, p_tenant uuid,
    p_family uuid, p_auth_time timestamptz, p_auth_method text) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  new_id uuid;
BEGIN
  IF p_user IS NULL OR p_tenant IS NULL OR p_family IS NULL OR p_auth_time IS NULL
     OR p_auth_method IS NULL OR p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'mint_session: invalid argument' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM m01_identity.refresh_tokens r
                  WHERE r.family_id = p_family AND r.user_id = p_user AND NOT r.revoked) THEN
    RAISE EXCEPTION 'mint_session: not a live refresh family of that user'
      USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM oaf.memberships m
                  WHERE m.user_id = p_user AND m.tenant_id = p_tenant) THEN
    RAISE EXCEPTION 'mint_session: not a member of that tenant' USING ERRCODE = '42501';
  END IF;
  BEGIN
    INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, auth_time, auth_method,
                                 refresh_family_id, expires_at)
    VALUES (p_hash, p_tenant, 'session', p_user, p_auth_time, p_auth_method, p_family,
            now() + interval '15 minutes')
    RETURNING credential_id INTO new_id;
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'mint_session: that credential already exists' USING ERRCODE = '23505';
  END;
  RETURN new_id;
END
$$"""

# A24 (rulings R16, R21): the owner's login to undo a deletion, now carrying the cookie's family.
# The family is checked before the membership, so the oracle boundary of 0011 is unchanged.
MINT_RESTORE_SESSION = """CREATE FUNCTION oaf.mint_restore_session(p_user uuid,
    p_hash text, p_membership uuid, p_family uuid)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
  member_role text;
  link_state text;
  grace_end timestamptz;
  new_id uuid;
BEGIN
  IF p_user IS NULL OR p_membership IS NULL OR p_family IS NULL
     OR p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'mint_restore_session: invalid argument' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM m01_identity.refresh_tokens r
                  WHERE r.family_id = p_family AND r.user_id = p_user AND NOT r.revoked) THEN
    RAISE EXCEPTION 'mint_restore_session: not a live refresh family of that user'
      USING ERRCODE = '22023';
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
                                 auth_method, refresh_family_id, expires_at)
    VALUES (p_hash, new_id, target, 'session', p_user, now(), 'restore', p_family,
            now() + interval '15 minutes');
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'mint_restore_session: that credential already exists'
      USING ERRCODE = '23505';
  END;
  RETURN new_id;
END
$$"""

# A127: every session of one refresh family, in the transaction that revokes the family's refresh
# tokens under the family lock. Pattern: oaf.revoke_all_sessions(uuid) (A11).
REVOKE_SESSION_FAMILY = """CREATE FUNCTION oaf.revoke_session_family(p_family uuid)
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  revoked_count integer;
BEGIN
  IF p_family IS NULL THEN
    RAISE EXCEPTION 'revoke_session_family: invalid argument' USING ERRCODE = '22023';
  END IF;
  UPDATE oaf.credentials SET revoked = true
   WHERE kind = 'session' AND refresh_family_id = p_family AND NOT revoked;
  GET DIAGNOSTICS revoked_count = ROW_COUNT;
  RETURN revoked_count;
END
$$"""

# A128: the one session row with this hash, for logout's presented bearer. Never another kind, and
# never an error on a well-formed hash, so logout still refuses nothing.
REVOKE_SESSION = """CREATE FUNCTION oaf.revoke_session(p_hash text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'revoke_session: invalid argument' USING ERRCODE = '22023';
  END IF;
  UPDATE oaf.credentials SET revoked = true
   WHERE hash = p_hash AND kind = 'session';
  RETURN FOUND;
END
$$"""

OLD_MINT_SESSION = "oaf.mint_session(uuid, text, uuid)"
NEW_MINT_SESSION = "oaf.mint_session(uuid, text, uuid, uuid, timestamptz, text)"
OLD_MINT_RESTORE = "oaf.mint_restore_session(uuid, text, uuid)"
NEW_MINT_RESTORE = "oaf.mint_restore_session(uuid, text, uuid, uuid)"
A127 = "oaf.revoke_session_family(uuid)"
A128 = "oaf.revoke_session(text)"

# The two minting definers, dropped and created as their owner under the momentary grant.
AS_MINTING = (
    f"GRANT {MINTING} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA oaf TO {MINTING}",
    f"SET ROLE {MINTING}",
    f"DROP FUNCTION {OLD_MINT_SESSION}",
    MINT_SESSION,
    f"REVOKE EXECUTE ON FUNCTION {NEW_MINT_SESSION} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {NEW_MINT_SESSION} TO oaf_auth",
    f"DROP FUNCTION {OLD_MINT_RESTORE}",
    MINT_RESTORE_SESSION,
    f"REVOKE EXECUTE ON FUNCTION {NEW_MINT_RESTORE} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {NEW_MINT_RESTORE} TO oaf_auth",
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA oaf FROM {MINTING}",
    f"REVOKE {MINTING} FROM oaf_owner",
)

# A127 and A128, owned by the migration login itself, as A11 is.
REVOKERS = (
    REVOKE_SESSION_FAMILY,
    REVOKE_SESSION,
    f"REVOKE EXECUTE ON FUNCTION {A127} FROM PUBLIC",
    f"REVOKE EXECUTE ON FUNCTION {A128} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {A127} TO oaf_auth",
    f"GRANT EXECUTE ON FUNCTION {A128} TO oaf_auth",
)


def upgrade() -> None:
    for statement in (*TABLES, *MINTING_GRANTS, *AS_MINTING, *REVOKERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
