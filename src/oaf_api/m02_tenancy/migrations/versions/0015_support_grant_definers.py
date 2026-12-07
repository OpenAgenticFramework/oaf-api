# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M2's support grants: A67-A70 and A109 ``oaf.current_support_grants()`` (oaf-api#126).

A publisher asks one of its buyers for time-boxed access beyond its installations; a buyer admin
approves or rejects; either side revokes. Every row involved lives in the **buyer's** tenant, so
every write here crosses the tenant wall and runs in a definer owned by ``oaf_tenancy``
(``NOLOGIN BYPASSRLS``, ruling R21), in the R21 step order of ``0002_tenancy_definers``:

0. **The kind check** (R35, C61), an allowlist: ``session`` and ``api_key`` for A67, A68 and A70;
   for A69, ``session`` only to approve or reject and ``session`` or ``api_key`` to revoke. A
   ``delegation`` is never admitted, which is the database half of two rules at once: a
   publisher's delegation into the buyer cannot approve its own grant, and a support-grant
   delegation is **read-only in phase 1** (M02 OQ 4): every M2 definer refuses a write made under
   it. The app-layer refusal is oaf-api#138's.
1. **Verify the caller** on a row outside the wall: the buyer's ``oaf.tenant_links`` row names the
   caller as its parent (A67), the grant's ``oaf.support_grant_links`` row names the caller as its
   buyer or its publisher (A69, A70), the ``oaf.installations`` row names it as the publisher (A70).
2. **Take the target from that row.** No argument names a tenant. A grant id that is not the
   caller's to act on answers ``tenant.grant_not_found``, the same as one that does not exist, so a
   call cannot tell a tenant whether somebody else's grant exists.
3. No lifecycle row: none of these is a create, delete or restore.
4. **Keep ``oaf.support_grant_links`` in step** with ``support_grants`` in the same statement order
   in every body (the authority row is locked first, then the grant row, as ``0002`` locks
   ``tenant_links`` before ``tenants``), and write the outbox event in the transaction.

**A109** ``oaf.current_support_grants()`` is the body measured by the R21 gate
(``measurements/r21_schema.sql``; PASS 2026-10-31, eight clauses), unchanged, and owned by
``oaf_owner`` as the measurement had it and as the other ``oaf.current_*`` helpers are (coordinator
ruling on oaf-api#126, 2026-11-04; README A109 is amended to match): the live ``delegation`` in
scope, its support grants that are ``approved``, unexpired, for that delegation's own buyer and
from its own publisher; ``{}`` for any other credential. The reusable policy clause that calls it is
``SUPPORT_GRANT_CLAUSE`` in the guard manifest, and no phase 1 table carries it (coordinator ruling
on oaf-api#126, 2026-11-01): it is proved on a test-only table in ``tests/db``.

**A delegation reads none of this module's tenant rows** (coordinator ruling on oaf-api#126,
2026-11-04). ``support_grants``, ``delegations`` and ``exports`` change from the plain tenant wall
to ``NO_DELEGATION_WALL``: the tenant wall, and the presented credential is not a ``delegation``.
A delegation reaches its own grants only through A109, and none of the three tables is a reach M02
*PublisherAccess* names. ``tenants`` keeps its own-row wall: ``getCurrentTenant`` admits a
delegation (section 3).

**Expiry is read, not written.** Nothing here rewrites an approved grant to ``expired`` when its
time passes: A109, ``oaf.mint_delegation_for_grant`` and A70 all compare ``expires_at`` with
``now()``, so access ends at ``expires_at`` + 0 s whether or not a row says so. A68 and A69 report
an approved grant past its time as ``expired``, and A69 refuses every change to one.

Worker rulings (non-security gaps in the contract):

* Worker ruling: ``support_grants`` gains ``requested_at timestamptz NOT NULL DEFAULT now()``.
  Section 2's ``SupportGrant`` returns ``requested_at``; section 1's column list has no column it
  could come from.
* Worker ruling: A67's duration is stored in seconds (``make_interval(secs => ...)``), so
  approval adds exactly that many seconds; an interval in days would add calendar days, which are
  23 or 25 hours across a daylight-saving change in the session's time zone. Zero, negative or
  NULL is ``22023``; above 24 hours is ``tenant.grant_duration_too_long`` (M02 OQ 7's 24 h).
* Worker ruling: A67 refuses a buyer that is ``deleted`` with ``tenant.invalid_state``; a
  suspended buyer may still be asked (the buyer decides, and approval refuses a suspended buyer).
* Worker ruling: who acted (``requested_by``, ``approved_by``, ``revoked_by``, ``issued_to``) is the
  caller's subject when the credential has one, else its kind (an ``api_key`` carries no subject
  here, and its key id is not readable by this owner).
* Worker ruling: the three returning definers answer the grant's own fields and never the other
  party's: no publisher id or name to a buyer, ``buyer_id`` only to the publisher that asked.
  ``SupportGrant.publisher_name`` is the service's to fill (oaf-api#138).
* Worker ruling: A69 revokes from ``requested`` as well as from a live ``approved`` (the publisher
  withdraws its request, the buyer declines it). The delegations under a revoked grant are revoked
  by the service through ``M01.revoke_delegations`` in the same transaction (section 2); A109 reads
  nothing under them the moment the link row says ``revoked``.
* Worker ruling: A70's three ids are the delegation id, the installation and the grant, exactly one
  of the last two. Its actions must be a subset of the grant's for a grant, and of the three
  ``installation.*`` publisher actions for an installation; its expiry must be after ``now()``, at
  most ``now()`` + 15 minutes (M1's minting lifetime, read in the same transaction) and, for a
  grant, at most the grant's expiry.
* Worker ruling: A109 is executable by ``oaf_app`` alone. No phase 1 table carries the clause; the
  module whose table first applies it adds its other readers (``granted_later``), because a policy
  calling a function its reader cannot execute fails that reader's every query.

A29 ``oaf.record_installation_access`` is not here: it is pinned phase 5 by the coordinator's
ruling on oaf-api#122 (2026-11-02), which postdates this issue's body.

Each definer is one plain string literal, because the guard reads the expected body from this
file's own text.
"""

from alembic import op

revision = "0015_support_grant_definers"
down_revision = "0014_has_buyers"
branch_labels = None
depends_on = None

SCHEMA = "m02_tenancy"

TABLE_CHANGES = (
    f"ALTER TABLE {SCHEMA}.support_grants "
    "ADD COLUMN requested_at timestamptz NOT NULL DEFAULT now()",
)

DEFINERS: tuple[str, ...] = (
    # A109 (R21 measurement, M02 OQ 4): the support grants of the live delegation in scope. The body
    # the gate measured, owned by oaf_owner (the migrate login creates it and keeps it). Every
    # condition is the credential's own: the hash and the tenant the scope statement set must match
    # one live delegation row, and the grant must be that row's, for its buyer, from its acting
    # publisher, approved and unexpired.
    """CREATE FUNCTION oaf.current_support_grants() RETURNS uuid[]
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  found_ids uuid[];
BEGIN
  SELECT COALESCE(array_agg(s.grant_id ORDER BY s.grant_id), '{}'::uuid[])
    INTO found_ids
    FROM oaf.credentials c
    JOIN oaf.credential_grants g ON g.credential_hash = c.hash
    JOIN oaf.support_grant_links s ON s.grant_id = g.support_grant_id
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind = 'delegation'
     AND s.buyer_id = c.tenant_id
     AND s.publisher_id = c.acting_tenant_id
     AND s.state = 'approved'
     AND s.expires_at > now();
  RETURN COALESCE(found_ids, '{}'::uuid[]);
END
$$""",
    # A67 (R21, C61): the publisher asks its own buyer. The buyer is the verified tenant_links row
    # whose parent is the caller; the grant id is generated here. The row is the buyer's, and so is
    # the event: the buyer's consumer emails its admins (section 4), the publisher reads no member.
    """CREATE FUNCTION m02_tenancy.request_support_grant(p_buyer uuid, p_actions text[],
                                                p_duration interval, p_reason text)
RETURNS TABLE (id uuid, buyer_id uuid, actions text[], reason text, state text,
               requested_at timestamptz, duration interval, expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  target uuid;
  target_parent uuid;
  target_state text;
  wanted text[];
  seconds numeric;
  new_grant uuid;
  actor text;
BEGIN
  IF NOT COALESCE(oaf.current_credential_kind() IN ('session', 'api_key'), false) THEN
    RAISE EXCEPTION 'request_support_grant: credential kind not admitted' USING ERRCODE = '42501';
  END IF;
  caller := oaf.current_tenant();
  IF caller IS NULL THEN
    RAISE EXCEPTION 'request_support_grant: no derived tenant' USING ERRCODE = '42501';
  END IF;
  IF p_buyer = caller THEN
    RAISE EXCEPTION 'request_support_grant: the target is the caller' USING ERRCODE = '42501';
  END IF;
  SELECT l.tenant_id, l.parent_id, l.state INTO target, target_parent, target_state
    FROM oaf.tenant_links l WHERE l.tenant_id = p_buyer FOR SHARE;
  IF target IS NULL OR target_parent IS DISTINCT FROM caller OR target = caller THEN
    RAISE EXCEPTION 'tenant.not_parent' USING ERRCODE = 'P0001';
  END IF;
  IF target_state = 'deleted' THEN
    RAISE EXCEPTION 'tenant.invalid_state' USING ERRCODE = 'P0001';
  END IF;
  IF p_actions IS NULL OR cardinality(p_actions) = 0 OR array_position(p_actions, NULL) IS NOT NULL
     OR NOT p_actions <@ ARRAY['runs.read_outside_installations', 'definitions.read',
                               'definitions.write']::text[] THEN
    RAISE EXCEPTION 'request_support_grant: invalid actions' USING ERRCODE = '22023';
  END IF;
  IF p_reason IS NULL OR length(p_reason) NOT BETWEEN 1 AND 2000 THEN
    RAISE EXCEPTION 'request_support_grant: invalid reason' USING ERRCODE = '22023';
  END IF;
  seconds := extract(epoch FROM p_duration);
  IF seconds IS NULL OR seconds <= 0 THEN
    RAISE EXCEPTION 'request_support_grant: invalid duration' USING ERRCODE = '22023';
  END IF;
  IF seconds > 86400 THEN
    RAISE EXCEPTION 'tenant.grant_duration_too_long' USING ERRCODE = 'P0001';
  END IF;
  wanted := ARRAY(SELECT DISTINCT a FROM unnest(p_actions) a ORDER BY a);
  actor := COALESCE(oaf.current_subject()::text, oaf.current_credential_kind());
  new_grant := gen_random_uuid();
  INSERT INTO m02_tenancy.support_grants AS g
         (tenant_id, id, publisher_tenant_id, actions, reason, requested_by, state, duration)
  VALUES (target, new_grant, caller, wanted, p_reason, actor, 'requested',
          make_interval(secs => seconds::double precision));
  INSERT INTO oaf.support_grant_links (grant_id, buyer_id, publisher_id, state, expires_at)
  VALUES (new_grant, target, caller, 'requested', NULL);
  INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
  VALUES (gen_random_uuid(), target, 'tenancy.support_grant.requested',
          oaf.current_credential_kind(), caller::text,
          jsonb_build_object('grant_id', new_grant, 'publisher_tenant_id', caller,
                             'actions', to_jsonb(wanted), 'duration_hours', seconds / 3600));
  RETURN QUERY
    SELECT g.id, g.tenant_id, g.actions, g.reason, g.state, g.requested_at, g.duration,
           g.expires_at
      FROM m02_tenancy.support_grants g WHERE g.tenant_id = target AND g.id = new_grant;
END
$$""",
    # A68 (R21, C61): the grants the caller's tenant asked for, keyset paged on the grant id. The
    # caller is matched on publisher_tenant_id and never on an argument; a cursor that is not a
    # uuid is refused rather than read as the start of the list.
    """CREATE FUNCTION m02_tenancy.list_requested_support_grants(p_limit integer, p_after text)
RETURNS TABLE (id uuid, buyer_id uuid, actions text[], reason text, state text,
               requested_at timestamptz, duration interval, expires_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  cursor_id uuid;
BEGIN
  IF NOT COALESCE(oaf.current_credential_kind() IN ('session', 'api_key'), false) THEN
    RAISE EXCEPTION 'list_requested_support_grants: credential kind not admitted'
      USING ERRCODE = '42501';
  END IF;
  caller := oaf.current_tenant();
  IF caller IS NULL THEN
    RAISE EXCEPTION 'list_requested_support_grants: no derived tenant' USING ERRCODE = '42501';
  END IF;
  IF p_after IS NOT NULL THEN
    BEGIN
      cursor_id := p_after::uuid;
    EXCEPTION WHEN invalid_text_representation THEN
      RAISE EXCEPTION 'request.bad_cursor' USING ERRCODE = 'P0001';
    END;
  END IF;
  RETURN QUERY
    SELECT g.id, g.tenant_id, g.actions, g.reason,
           CASE WHEN g.state = 'approved' AND g.expires_at <= now() THEN 'expired'
                ELSE g.state END,
           g.requested_at, g.duration, g.expires_at
      FROM m02_tenancy.support_grants g
     WHERE g.publisher_tenant_id = caller
       AND g.tenant_id <> caller
       AND (cursor_id IS NULL OR g.id > cursor_id)
     ORDER BY g.id
     LIMIT LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200);
END
$$""",
    # A69 (R21, C61): approve, reject or revoke. Approve and reject are the buyer's admin, in a
    # session (a person decides; M01 section 1 gives this owner the membership read for exactly
    # that); revoke is the buyer or the requesting publisher, in a session or with an API key.
    # The grant and its party are read from the authority row, locked, then the grant row.
    """CREATE FUNCTION m02_tenancy.set_support_grant_state(p_grant uuid, p_state text)
RETURNS TABLE (id uuid, buyer_id uuid, actions text[], reason text, state text,
               requested_at timestamptz, duration interval, expires_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  caller_kind text;
  link_buyer uuid;
  link_publisher uuid;
  link_state text;
  link_expires timestamptz;
  grant_row uuid;
  grant_duration interval;
  buyer_parent uuid;
  buyer_state text;
  side text;
  actor text;
  ends timestamptz;
BEGIN
  caller_kind := oaf.current_credential_kind();
  IF NOT COALESCE(caller_kind IN ('session', 'api_key'), false) THEN
    RAISE EXCEPTION 'set_support_grant_state: credential kind not admitted'
      USING ERRCODE = '42501';
  END IF;
  IF p_grant IS NULL OR p_state IS NULL OR p_state NOT IN ('approved', 'rejected', 'revoked') THEN
    RAISE EXCEPTION 'set_support_grant_state: invalid argument' USING ERRCODE = '22023';
  END IF;
  IF p_state IN ('approved', 'rejected') AND caller_kind IS DISTINCT FROM 'session' THEN
    RAISE EXCEPTION 'set_support_grant_state: credential kind not admitted'
      USING ERRCODE = '42501';
  END IF;
  caller := oaf.current_tenant();
  IF caller IS NULL THEN
    RAISE EXCEPTION 'set_support_grant_state: no derived tenant' USING ERRCODE = '42501';
  END IF;
  SELECT s.buyer_id, s.publisher_id, s.state, s.expires_at
    INTO link_buyer, link_publisher, link_state, link_expires
    FROM oaf.support_grant_links s WHERE s.grant_id = p_grant FOR UPDATE;
  IF link_buyer IS NULL OR link_buyer = link_publisher THEN
    RAISE EXCEPTION 'tenant.grant_not_found' USING ERRCODE = 'P0001';
  END IF;
  IF caller = link_buyer THEN
    side := 'buyer';
  ELSIF caller = link_publisher AND p_state = 'revoked' THEN
    side := 'publisher';
  ELSE
    RAISE EXCEPTION 'tenant.grant_not_found' USING ERRCODE = 'P0001';
  END IF;
  SELECT g.id, g.duration INTO grant_row, grant_duration
    FROM m02_tenancy.support_grants g
   WHERE g.tenant_id = link_buyer AND g.id = p_grant AND g.publisher_tenant_id = link_publisher
   FOR UPDATE;
  IF grant_row IS NULL THEN
    RAISE EXCEPTION 'tenant.grant_not_found' USING ERRCODE = 'P0001';
  END IF;
  IF p_state IN ('approved', 'rejected') AND NOT EXISTS (
       SELECT 1 FROM oaf.memberships m
        WHERE m.tenant_id = caller AND m.user_id = oaf.current_subject()
          AND m.role IN ('admin', 'owner')) THEN
    RAISE EXCEPTION 'set_support_grant_state: an admin session is required'
      USING ERRCODE = '42501';
  END IF;
  -- An approved grant past its time is expired, whatever its row says, and stays as it is.
  IF link_state = 'approved' AND link_expires <= now() THEN
    RAISE EXCEPTION 'tenant.grant_invalid_state' USING ERRCODE = 'P0001';
  END IF;
  IF (p_state IN ('approved', 'rejected') AND link_state <> 'requested')
     OR (p_state = 'revoked' AND link_state NOT IN ('requested', 'approved')) THEN
    RAISE EXCEPTION 'tenant.grant_invalid_state' USING ERRCODE = 'P0001';
  END IF;
  actor := COALESCE(oaf.current_subject()::text, caller_kind);
  IF p_state = 'approved' THEN
    -- The buyer approves only while it is active and the grant's publisher is still its parent.
    SELECT l.parent_id, l.state INTO buyer_parent, buyer_state
      FROM oaf.tenant_links l WHERE l.tenant_id = link_buyer FOR SHARE;
    IF buyer_state IS DISTINCT FROM 'active' THEN
      RAISE EXCEPTION 'tenant.suspended' USING ERRCODE = 'P0001';
    END IF;
    IF buyer_parent IS DISTINCT FROM link_publisher THEN
      RAISE EXCEPTION 'tenant.grant_invalid_state' USING ERRCODE = 'P0001';
    END IF;
    ends := now() + grant_duration;
    UPDATE m02_tenancy.support_grants g
       SET state = 'approved', approved_by = actor, approved_at = now(), expires_at = ends
     WHERE g.tenant_id = link_buyer AND g.id = p_grant;
    UPDATE oaf.support_grant_links s
       SET state = 'approved', expires_at = ends WHERE s.grant_id = p_grant;
    INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
    VALUES (gen_random_uuid(), link_buyer, 'tenancy.support_grant.approved', caller_kind,
            caller::text, jsonb_build_object('grant_id', p_grant, 'expires_at', ends));
  ELSIF p_state = 'rejected' THEN
    UPDATE m02_tenancy.support_grants g SET state = 'rejected'
     WHERE g.tenant_id = link_buyer AND g.id = p_grant;
    UPDATE oaf.support_grant_links s SET state = 'rejected' WHERE s.grant_id = p_grant;
    INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
    VALUES (gen_random_uuid(), link_buyer, 'tenancy.support_grant.rejected', caller_kind,
            caller::text, jsonb_build_object('grant_id', p_grant));
  ELSE
    UPDATE m02_tenancy.support_grants g
       SET state = 'revoked', revoked_by = actor, revoked_at = now()
     WHERE g.tenant_id = link_buyer AND g.id = p_grant;
    UPDATE oaf.support_grant_links s SET state = 'revoked' WHERE s.grant_id = p_grant;
    INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
    VALUES (gen_random_uuid(), link_buyer, 'tenancy.support_grant.revoked', caller_kind,
            caller::text, jsonb_build_object('grant_id', p_grant, 'by', side));
  END IF;
  RETURN QUERY
    SELECT g.id, CASE WHEN side = 'publisher' THEN g.tenant_id END, g.actions, g.reason, g.state,
           g.requested_at, g.duration, g.expires_at
      FROM m02_tenancy.support_grants g WHERE g.tenant_id = link_buyer AND g.id = p_grant;
END
$$""",
    # A70 (R21, C61): the metadata row of a delegation the caller has just minted, in the buyer's
    # delegations. The buyer comes from the grant's or the installation's authority row, whose
    # publisher must be the caller; the row's actions and expiry can only narrow what that row
    # allows, so the metadata never says more than the credential can do.
    """CREATE FUNCTION m02_tenancy.record_delegation(p_delegation uuid, p_installation uuid,
                                            p_grant uuid, p_actions text[],
                                            p_expires_at timestamptz)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  buyer uuid;
  allowed text[];
  grant_end timestamptz;
BEGIN
  IF NOT COALESCE(oaf.current_credential_kind() IN ('session', 'api_key'), false) THEN
    RAISE EXCEPTION 'record_delegation: credential kind not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_delegation IS NULL OR (p_installation IS NULL) = (p_grant IS NULL)
     OR p_actions IS NULL OR cardinality(p_actions) = 0
     OR array_position(p_actions, NULL) IS NOT NULL OR p_expires_at IS NULL THEN
    RAISE EXCEPTION 'record_delegation: invalid argument' USING ERRCODE = '22023';
  END IF;
  caller := oaf.current_tenant();
  IF caller IS NULL THEN
    RAISE EXCEPTION 'record_delegation: no derived tenant' USING ERRCODE = '42501';
  END IF;
  IF p_grant IS NOT NULL THEN
    SELECT s.buyer_id, s.expires_at, g.actions INTO buyer, grant_end, allowed
      FROM oaf.support_grant_links s
      JOIN m02_tenancy.support_grants g
        ON g.tenant_id = s.buyer_id AND g.id = s.grant_id
       AND g.publisher_tenant_id = s.publisher_id
     WHERE s.grant_id = p_grant AND s.publisher_id = caller AND s.buyer_id <> caller
       AND s.state = 'approved' AND s.expires_at > now()
     FOR SHARE OF s;
    IF buyer IS NULL THEN
      RAISE EXCEPTION 'tenant.grant_not_active' USING ERRCODE = 'P0001';
    END IF;
  ELSE
    SELECT i.tenant_id INTO buyer
      FROM oaf.installations i
     WHERE i.installation_id = p_installation AND i.publisher_tenant_id = caller
       AND i.tenant_id <> caller;
    IF buyer IS NULL THEN
      RAISE EXCEPTION 'tenant.no_access' USING ERRCODE = 'P0001';
    END IF;
    allowed := ARRAY['installation.manage', 'installation.settings.publisher_managed',
                     'installation.data.read']::text[];
  END IF;
  IF NOT p_actions <@ allowed THEN
    RAISE EXCEPTION 'tenant.action_not_allowed' USING ERRCODE = 'P0001';
  END IF;
  IF p_expires_at <= now() OR p_expires_at > now() + interval '15 minutes'
     OR p_expires_at > COALESCE(grant_end, p_expires_at) THEN
    RAISE EXCEPTION 'record_delegation: expiry out of range' USING ERRCODE = '22023';
  END IF;
  BEGIN
    INSERT INTO m02_tenancy.delegations
           (tenant_id, id, publisher_tenant_id, installation_id, support_grant_id, actions,
            issued_to, expires_at)
    VALUES (buyer, p_delegation, caller, p_installation, p_grant,
            ARRAY(SELECT DISTINCT a FROM unnest(p_actions) a ORDER BY a),
            COALESCE(oaf.current_subject()::text, oaf.current_credential_kind()), p_expires_at);
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'record_delegation: that delegation is already recorded'
      USING ERRCODE = '23505';
  END;
  RETURN p_delegation;
END
$$""",
)

TENANCY_SIGNATURES = (
    f"{SCHEMA}.request_support_grant(uuid, text[], interval, text)",
    f"{SCHEMA}.list_requested_support_grants(integer, text)",
    f"{SCHEMA}.set_support_grant_state(uuid, text)",
    f"{SCHEMA}.record_delegation(uuid, uuid, uuid, text[], timestamptz)",
)
A109 = "oaf.current_support_grants()"

# What these four bodies read and write that oaf_tenancy could not already, and nothing else.
# Column-level UPDATE, as 0002 grants it: a grant's buyer, publisher, actions, reason, requester
# and duration are written once, by the insert, and no body here may rewrite them.
TENANCY_GRANTS = (
    f"GRANT SELECT, INSERT ON {SCHEMA}.support_grants TO oaf_tenancy",
    f"GRANT UPDATE (state, approved_by, approved_at, expires_at, revoked_by, revoked_at) "
    f"ON {SCHEMA}.support_grants TO oaf_tenancy",
    # Insert only: a delegation's metadata is written once and removed only by the purge.
    f"GRANT SELECT, INSERT ON {SCHEMA}.delegations TO oaf_tenancy",
    "GRANT SELECT, INSERT ON oaf.support_grant_links TO oaf_tenancy",
    "GRANT UPDATE (state, expires_at) ON oaf.support_grant_links TO oaf_tenancy",
    # A70's installation form (M01 section 1 names this grant for record_delegation).
    "GRANT SELECT (installation_id, tenant_id, publisher_tenant_id) ON oaf.installations "
    "TO oaf_tenancy",
)

EXECUTE_GRANTS = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in (*TENANCY_SIGNATURES, A109)),
    *(f"GRANT EXECUTE ON FUNCTION {sig} TO oaf_app" for sig in (*TENANCY_SIGNATURES, A109)),
)

# The momentary grant (oaf-api#21), with CREATE on the schema for the ownership change alone. A109
# is not handed over: oaf_owner, which creates it, is its owner.
OWNERS = (
    "GRANT oaf_tenancy TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_tenancy",
    *(f"ALTER FUNCTION {sig} OWNER TO oaf_tenancy" for sig in TENANCY_SIGNATURES),
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_tenancy",
    "REVOKE oaf_tenancy FROM oaf_owner",
)


# The tenant wall less a delegation, written out as the manifest's NO_DELEGATION_WALL is (the
# guard compares the deparse of this text with that pin). One policy per table, replaced in place.
NO_DELEGATION_WALL = (
    "tenant_id = (SELECT oaf.current_tenant()) "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation'"
)
NO_DELEGATION_TABLES = ("support_grants", "delegations", "exports")
WALLS = tuple(
    statement
    for table in NO_DELEGATION_TABLES
    for statement in (
        f"DROP POLICY tenant_wall ON {SCHEMA}.{table}",
        f"CREATE POLICY tenant_wall ON {SCHEMA}.{table} "
        f"USING ({NO_DELEGATION_WALL}) WITH CHECK ({NO_DELEGATION_WALL})",
    )
)


def upgrade() -> None:
    for statement in (
        *TABLE_CHANGES,
        *DEFINERS,
        *TENANCY_GRANTS,
        *EXECUTE_GRANTS,
        *OWNERS,
        *WALLS,
    ):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
