# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M1's definers after the owner decisions of 2026-11-01 on oaf-api#12 (G1, G2, G3).

* **G1** (M01 section 2 *Bearer value format*, contracts C73): ``oaf.mint_buyer_api_key(uuid)``
  builds its value as ``oafk_ten_<the buyer's tenant hex>_<secret>``; the tenant part comes from
  the lifecycle row it reads, never from an argument, and the stored hash covers the whole value.
* **G2** (M01 section 2, ruled 2026-11-01): ``oaf.mint_delegation_for_grant`` and
  ``oaf.mint_install_delegation`` record the minting caller's subject as the delegation's subject
  (``oaf/0003`` does the same for ``oaf.mint_delegation``).
* **G3** (README A110, ruled 2026-11-01): ``oaf.add_membership`` refuses an invitation whose
  tenant is not ``active`` (``auth.invitation_invalid``), and inserts the membership outside any
  subtransaction, so the row carries this transaction's id. A110
  ``m01_identity.write_membership_events`` then writes ``identity.invitation.accepted`` and
  ``identity.member.added`` to the inviting tenant's outbox in the same transaction, for a
  membership created in this transaction only.

The replaced definers keep their owner, grants and configuration (``CREATE OR REPLACE``). Only the
owner may replace a function, so ``oaf_owner`` acts as each owner for its statements alone (the
baseline's momentary grant) and gives the membership and the schema privilege back at once.

A110's owner is ``EVENTS`` below, M1's membership-events role (``NOLOGIN BYPASSRLS``): the
invitee's credential belongs to another tenant, so the outbox rows must pass the wall by the
owner's bypass, and no ``oaf`` definer's owner may hold an outbox grant (ruling R38). It reads
the memberships and the invitation columns the match needs, reads and inserts M1's outbox, and
executes ``oaf.current_subject()`` (granted in ``oaf/0003``). Nothing else.

This revision joins the chain's two heads.
"""

from alembic import op

SCHEMA = "m01_identity"
# Built from the module name, never spelled out (see 0002).
EVENTS = f"{SCHEMA}_membership_events"
ACCEPT = "oaf_invitation_accept"
WRITE_EVENTS = f"{SCHEMA}.write_membership_events(uuid)"

revision = "0004_tenant_bound_values"
down_revision = ("0003_add_membership", "0003_owner_runs_operator_check")
branch_labels = None
depends_on = None

# A22 (rulings R16, R21, R34, R39): the buyer's first key, keyed on the `create` lifecycle row
# by `publisher` of this transaction: admin role, self-rotating, expiring at the installation's
# buyer first-key lifetime and never more than one year. The value is returned once.
BUYER_KEY = """CREATE OR REPLACE FUNCTION oaf.mint_buyer_api_key(p_lifecycle uuid)
RETURNS TABLE (api_key_id uuid, credential text, expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  buyer uuid;
  lifetime interval;
  key_expiry timestamptz;
  new_id uuid;
  bearer text;
BEGIN
  SELECT l.target_tenant_id INTO buyer
    FROM oaf.lifecycle_ops l
   WHERE l.id = p_lifecycle
     AND l.op = 'create'
     AND l."by" = 'publisher'
     AND l.txid = pg_current_xact_id();
  IF buyer IS NULL THEN
    RAISE EXCEPTION 'mint_buyer_api_key: not a buyer create row of this transaction'
      USING ERRCODE = '42501';
  END IF;
  SELECT s.buyer_first_key_lifetime INTO lifetime
    FROM m01_identity.installation_auth_settings s;
  key_expiry := least(now() + COALESCE(lifetime, interval '90 days'), now() + interval '1 year');
  new_id := gen_random_uuid();
  bearer := 'oafk_ten_' || replace(buyer::text, '-', '') || '_'
            || replace(gen_random_uuid()::text, '-', '')
            || replace(gen_random_uuid()::text, '-', '');
  BEGIN
    INSERT INTO oaf.credentials (hash, credential_id, tenant_id, kind, expires_at)
    VALUES (encode(sha256(convert_to(bearer, 'UTF8')), 'hex'), new_id, buyer, 'api_key',
            key_expiry);
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'mint_buyer_api_key: that credential already exists' USING ERRCODE = '23505';
  END;
  BEGIN
    INSERT INTO m01_identity.api_keys (tenant_id, id, name, role, expires_at, self_rotating)
    VALUES (buyer, new_id, 'first key', 'admin', key_expiry, true);
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'mint_buyer_api_key: the buyer already has its first key'
      USING ERRCODE = '42501';
  END;
  api_key_id := new_id;
  credential := bearer;
  expires_at := key_expiry;
  RETURN NEXT;
END
$$"""

DELEGATIONS = (
    # A40 (M02 OQ 4): a support-grant delegation. Buyer and publisher come from the grant's
    # authority row; refused unless it is approved, unexpired and the caller's derived tenant is
    # its publisher. Expiry: 15 minutes (M02 OQ 7), capped at the grant's. Returns the buyer.
    # The subject is the caller's own (G2).
    """CREATE OR REPLACE FUNCTION oaf.mint_delegation_for_grant(p_hash text, p_grant uuid)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  publisher uuid;
  publisher_subject uuid;
  buyer uuid;
  grant_expiry timestamptz;
BEGIN
  IF p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$' OR p_grant IS NULL THEN
    RAISE EXCEPTION 'mint_delegation_for_grant: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT c.tenant_id, c.subject_id INTO publisher, publisher_subject
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind IN ('session', 'api_key');
  IF publisher IS NULL THEN
    RAISE EXCEPTION 'mint_delegation_for_grant: no publisher credential' USING ERRCODE = '42501';
  END IF;
  SELECT g.buyer_id, g.expires_at INTO buyer, grant_expiry
    FROM oaf.support_grant_links g
   WHERE g.grant_id = p_grant
     AND g.publisher_id = publisher
     AND g.state = 'approved'
     AND g.expires_at > now();
  IF buyer IS NULL THEN
    RAISE EXCEPTION 'mint_delegation_for_grant: not a live grant to this publisher'
      USING ERRCODE = '42501';
  END IF;
  BEGIN
    INSERT INTO oaf.credentials (hash, tenant_id, kind, acting_tenant_id, subject_id, expires_at)
    VALUES (p_hash, buyer, 'delegation', publisher, publisher_subject,
            least(now() + interval '15 minutes', grant_expiry));
    INSERT INTO oaf.credential_grants (credential_hash, support_grant_id)
    VALUES (p_hash, p_grant);
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'mint_delegation_for_grant: that credential already exists'
      USING ERRCODE = '23505';
  END;
  RETURN buyer;
END
$$""",
    # A41: a publisher's first install into its own buyer (6.2: no grant). The argument names the
    # other party; refused unless the buyer's authority link has the caller's derived tenant as its
    # parent. Allocates the installation, scopes the delegation to it alone, returns its id.
    # The subject is the caller's own (G2).
    """CREATE OR REPLACE FUNCTION oaf.mint_install_delegation(p_hash text, p_buyer uuid)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  publisher uuid;
  publisher_subject uuid;
  new_installation uuid;
BEGIN
  IF p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$' OR p_buyer IS NULL THEN
    RAISE EXCEPTION 'mint_install_delegation: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT c.tenant_id, c.subject_id INTO publisher, publisher_subject
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind IN ('session', 'api_key');
  IF publisher IS NULL THEN
    RAISE EXCEPTION 'mint_install_delegation: no publisher credential' USING ERRCODE = '42501';
  END IF;
  PERFORM 1 FROM oaf.tenant_links l
    WHERE l.tenant_id = p_buyer AND l.parent_id = publisher AND l.state = 'active';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'mint_install_delegation: not an active buyer of this publisher'
      USING ERRCODE = '42501';
  END IF;
  new_installation := gen_random_uuid();
  INSERT INTO oaf.installations (installation_id, tenant_id, publisher_tenant_id)
  VALUES (new_installation, p_buyer, publisher);
  BEGIN
    INSERT INTO oaf.credentials (hash, tenant_id, kind, acting_tenant_id, subject_id, expires_at)
    VALUES (p_hash, p_buyer, 'delegation', publisher, publisher_subject,
            now() + interval '15 minutes');
    INSERT INTO oaf.credential_grants (credential_hash, installation_id)
    VALUES (p_hash, new_installation);
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'mint_install_delegation: that credential already exists'
      USING ERRCODE = '23505';
  END;
  RETURN new_installation;
END
$$""",
)

# SQLSTATEs the API maps to its error codes (class OA is not used by Postgres):
#   OA001 auth.invitation_invalid  (unknown, accepted or revoked; or its tenant is not active,
#         read under a share lock so a concurrent suspension waits for the acceptance)
#   OA002 auth.invitation_expired
#   OA003 auth.invitation_email_mismatch
#   OA004 auth.already_member      (the caller is already a member of the inviting tenant)
#   OA005 the caller holds no live session for the tenant in scope (a non-session credential)
# The membership is inserted outside any subtransaction, so its row carries this transaction's id
# (what A110 checks). A concurrent acceptance of the same membership fails on the unique key
# (23505), which the API also answers with auth.already_member.
ADD_MEMBERSHIP = """CREATE OR REPLACE FUNCTION oaf.add_membership(p_token_hash text) RETURNS uuid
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
  PERFORM 1 FROM oaf.tenant_links l WHERE l.tenant_id = inv.tenant_id AND l.state = 'active'
     FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'add_membership: not a usable invitation' USING ERRCODE = 'OA001';
  END IF;
  IF inv.expires_at <= now() THEN
    RAISE EXCEPTION 'add_membership: the invitation has expired' USING ERRCODE = 'OA002';
  END IF;
  IF caller_email IS NULL OR lower(caller_email) <> lower(inv.email) THEN
    RAISE EXCEPTION 'add_membership: another email address' USING ERRCODE = 'OA003';
  END IF;
  PERFORM 1 FROM oaf.memberships m WHERE m.user_id = caller_user AND m.tenant_id = inv.tenant_id;
  IF FOUND THEN
    RAISE EXCEPTION 'add_membership: already a member' USING ERRCODE = 'OA004';
  END IF;
  new_id := gen_random_uuid();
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
  RETURN new_id;
END
$$"""

# A110 (ruled 2026-11-01): the two events of an acceptance, in the inviting tenant's outbox, in the
# transaction of the change. Only for a membership this transaction created (its row's xmin is
# this transaction's id), whose user is the caller's own subject, with exactly one invitation of
# that tenant accepted in this transaction; and once.
WRITE_MEMBERSHIP_EVENTS = """CREATE FUNCTION m01_identity.write_membership_events(p_membership uuid)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  member record;
  invitation uuid;
  accepted_count bigint;
  member_ref text;
  actor jsonb;
BEGIN
  IF p_membership IS NULL THEN
    RAISE EXCEPTION 'write_membership_events: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT m.id, m.tenant_id, m.user_id, m.role INTO member
    FROM oaf.memberships m
   WHERE m.id = p_membership
     AND m.xmin = pg_current_xact_id()::xid
     AND m.user_id = oaf.current_subject();
  IF NOT FOUND THEN
    RAISE EXCEPTION 'write_membership_events: not a membership of this transaction'
      USING ERRCODE = '42501';
  END IF;
  SELECT min(i.id::text)::uuid, count(*) INTO invitation, accepted_count
    FROM m01_identity.invitations i
   WHERE i.tenant_id = member.tenant_id
     AND i.accepted_at IS NOT NULL
     AND i.xmin = pg_current_xact_id()::xid;
  IF accepted_count <> 1 THEN
    RAISE EXCEPTION 'write_membership_events: no invitation accepted in this transaction'
      USING ERRCODE = '42501';
  END IF;
  member_ref := 'mbr_' || replace(member.id::text, '-', '');
  PERFORM 1 FROM m01_identity.outbox o
    WHERE o.tenant_id = member.tenant_id
      AND o.type = 'identity.member.added'
      AND o.payload ->> 'membership_id' = member_ref;
  IF FOUND THEN
    RAISE EXCEPTION 'write_membership_events: already written' USING ERRCODE = '42501';
  END IF;
  actor := jsonb_build_object('kind', 'user',
                              'id', 'usr_' || replace(member.user_id::text, '-', ''));
  INSERT INTO m01_identity.outbox (tenant_id, type, actor, payload)
  VALUES (member.tenant_id, 'identity.invitation.accepted', actor,
          jsonb_build_object('invitation_id', 'inv_' || replace(invitation::text, '-', ''),
                             'membership_id', member_ref)),
         (member.tenant_id, 'identity.member.added', actor,
          jsonb_build_object('membership_id', member_ref,
                             'user_id', 'usr_' || replace(member.user_id::text, '-', ''),
                             'role', member.role,
                             'via', 'invitation'));
END
$$"""

STATEMENTS = (
    # Replace each definer as its owner.
    "GRANT oaf_crossmint, oaf_minting, oaf_invitation_accept TO oaf_owner "
    "WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_crossmint, oaf_minting, oaf_invitation_accept",
    "SET ROLE oaf_crossmint",
    BUYER_KEY,
    "SET ROLE oaf_minting",
    *DELEGATIONS,
    # A2 now reads whether the tenant is active and whether the caller is already a member.
    "RESET ROLE",
    # UPDATE (tenant_id) is for the body's FOR SHARE lock alone, which holds a concurrent
    # suspension or deletion until the acceptance commits; no body updates the row.
    f"GRANT SELECT (tenant_id, state), UPDATE (tenant_id) ON oaf.tenant_links TO {ACCEPT}",
    f"GRANT SELECT (user_id, tenant_id) ON oaf.memberships TO {ACCEPT}",
    f"SET ROLE {ACCEPT}",
    ADD_MEMBERSHIP,
    "RESET ROLE",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_crossmint, oaf_minting, oaf_invitation_accept",
    "REVOKE oaf_crossmint, oaf_minting, oaf_invitation_accept FROM oaf_owner",
    # A110: created here, handed to its owner.
    WRITE_MEMBERSHIP_EVENTS,
    f"REVOKE EXECUTE ON FUNCTION {WRITE_EVENTS} FROM PUBLIC",
    f"GRANT EXECUTE ON FUNCTION {WRITE_EVENTS} TO oaf_app",
    f"GRANT USAGE ON SCHEMA oaf, {SCHEMA} TO {EVENTS}",
    f"GRANT SELECT ON oaf.memberships TO {EVENTS}",
    # xmin: "accepted in this transaction". Never the email or the token hash.
    f"GRANT SELECT (id, tenant_id, accepted_at, xmin) ON {SCHEMA}.invitations TO {EVENTS}",
    f"GRANT SELECT (tenant_id, type, payload), INSERT ON {SCHEMA}.outbox TO {EVENTS}",
    f"GRANT {EVENTS} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO {EVENTS}",
    f"ALTER FUNCTION {WRITE_EVENTS} OWNER TO {EVENTS}",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM {EVENTS}",
    f"REVOKE {EVENTS} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in STATEMENTS:
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
