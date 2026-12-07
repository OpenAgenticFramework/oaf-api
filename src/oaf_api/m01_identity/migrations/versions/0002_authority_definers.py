# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M1's authority definers: the ``oaf.*`` definers whose bodies touch ``oaf`` or ``m01_identity``
only, and ``m01_identity``'s own outbox reader, event-job and purge definers (Task 21a; Rulings N1,
N3: each is created here and nowhere else).

Every definer is ``plpgsql`` with ``SET search_path = pg_catalog`` and ``EXECUTE`` revoked from
``PUBLIC``; each is written out whole in one string so the coverage guard reads its expected body
from this file. None takes a tenant from an application role: the tenant comes from the caller's
live credential (``app.credential_hash`` and ``app.tenant_id`` must both agree with one live row),
or from a row the definer verifies in the current transaction. A credential hash is a bearer value:
a duplicate is re-raised without the original error's detail, which would quote it.

Not here: A1 (``oaf/0001``), A106 (Task 18), A94 (Task 22). A2 ``oaf.add_membership`` is not
written: its argument list is not in the contracts (see the manifest).
"""

from alembic import op

from oaf_api.db.guard.manifest import EMITTING_MODULES

SCHEMA = "m01_identity"
# Role names are built from the module names, never spelled out: a ``<module>_…`` role reads, to
# the data-access lint, as another module's schema.
READER = f"{SCHEMA}_outbox_reader"
EVENT_JOBS = f"{SCHEMA}_event_jobs"
# A92's EXECUTE list: the event-job owner of every module that emits from phase 1 (ruling R38).
PHASE1_EVENT_JOB_OWNERS = ", ".join(
    f"{module}_event_jobs" for module, phase in EMITTING_MODULES.items() if phase == 1
)

revision = "0002_authority_definers"
down_revision = "0001_identity"
branch_labels = None
depends_on = None

DEFINERS = (
    # A3 (ruling R36, Ruling I8): the tenant and the owner user come from a `create` lifecycle row
    # by `signup` or `setup` written in this transaction; no free tenant or user argument.
    """CREATE FUNCTION oaf.create_owner_membership(p_lifecycle uuid) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
  owner_user uuid;
  new_id uuid;
BEGIN
  SELECT l.target_tenant_id, l.owner_user_id INTO target, owner_user
    FROM oaf.lifecycle_ops l
   WHERE l.id = p_lifecycle
     AND l.op = 'create'
     AND l."by" IN ('signup', 'setup')
     AND l.txid = pg_current_xact_id()
     AND l.owner_user_id IS NOT NULL;
  IF target IS NULL THEN
    RAISE EXCEPTION 'create_owner_membership: not a create row of this transaction'
      USING ERRCODE = '42501';
  END IF;
  PERFORM 1 FROM oaf.memberships m WHERE m.tenant_id = target AND m.role = 'owner';
  IF FOUND THEN
    RAISE EXCEPTION 'create_owner_membership: the tenant already has an owner'
      USING ERRCODE = '42501';
  END IF;
  new_id := gen_random_uuid();
  INSERT INTO oaf.memberships (id, user_id, tenant_id, role)
  VALUES (new_id, owner_user, target, 'owner');
  RETURN new_id;
END
$$""",
    # A4: a membership of the caller's derived tenant; never the tenant's last owner. Returns the
    # role it had. Who may change which role is authorize's decision, before this call.
    """CREATE FUNCTION oaf.set_member_role(p_membership uuid, p_role text) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_tenant uuid;
  old_role text;
BEGIN
  IF p_membership IS NULL
     OR p_role IS NULL OR p_role NOT IN ('viewer', 'operator', 'builder', 'admin', 'owner') THEN
    RAISE EXCEPTION 'set_member_role: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT c.tenant_id INTO caller_tenant
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind IN ('session', 'api_key');
  IF caller_tenant IS NULL THEN
    RAISE EXCEPTION 'set_member_role: no member credential' USING ERRCODE = '42501';
  END IF;
  -- Lock the tenant's owners first, so two demotions cannot each leave the other as last owner.
  PERFORM 1 FROM oaf.memberships m
    WHERE m.tenant_id = caller_tenant AND m.role = 'owner' FOR UPDATE;
  SELECT m.role INTO old_role
    FROM oaf.memberships m
   WHERE m.id = p_membership AND m.tenant_id = caller_tenant
   FOR UPDATE;
  IF old_role IS NULL THEN
    RAISE EXCEPTION 'set_member_role: membership not found' USING ERRCODE = 'P0002';
  END IF;
  IF old_role = 'owner' AND p_role <> 'owner'
     AND (SELECT count(*) FROM oaf.memberships m
           WHERE m.tenant_id = caller_tenant AND m.role = 'owner') < 2 THEN
    RAISE EXCEPTION 'set_member_role: the last owner' USING ERRCODE = '55000';
  END IF;
  UPDATE oaf.memberships SET role = p_role WHERE id = p_membership;
  RETURN old_role;
END
$$""",
    # A5: a membership of the caller's derived tenant; never the last owner. The member's sessions
    # in this tenant end with it. Returns the removed member's user id.
    """CREATE FUNCTION oaf.remove_membership(p_membership uuid) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_tenant uuid;
  removed_user uuid;
  removed_role text;
BEGIN
  IF p_membership IS NULL THEN
    RAISE EXCEPTION 'remove_membership: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT c.tenant_id INTO caller_tenant
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind IN ('session', 'api_key');
  IF caller_tenant IS NULL THEN
    RAISE EXCEPTION 'remove_membership: no member credential' USING ERRCODE = '42501';
  END IF;
  PERFORM 1 FROM oaf.memberships m
    WHERE m.tenant_id = caller_tenant AND m.role = 'owner' FOR UPDATE;
  SELECT m.user_id, m.role INTO removed_user, removed_role
    FROM oaf.memberships m
   WHERE m.id = p_membership AND m.tenant_id = caller_tenant
   FOR UPDATE;
  IF removed_user IS NULL THEN
    RAISE EXCEPTION 'remove_membership: membership not found' USING ERRCODE = 'P0002';
  END IF;
  IF removed_role = 'owner'
     AND (SELECT count(*) FROM oaf.memberships m
           WHERE m.tenant_id = caller_tenant AND m.role = 'owner') < 2 THEN
    RAISE EXCEPTION 'remove_membership: the last owner' USING ERRCODE = '55000';
  END IF;
  DELETE FROM oaf.memberships WHERE id = p_membership;
  UPDATE oaf.credentials SET revoked = true
   WHERE tenant_id = caller_tenant AND kind = 'session' AND subject_id = removed_user;
  RETURN removed_user;
END
$$""",
    # A6: the derived tenant's members with their profiles (M01 section 2: the directory reads are
    # admitted for session, api_key, run, delegation and job). Nothing for any other caller.
    """CREATE FUNCTION oaf.member_profiles()
RETURNS TABLE (membership_id uuid, user_id uuid, role text, email text, name text, language text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_tenant uuid;
BEGIN
  SELECT c.tenant_id INTO caller_tenant
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind IN ('session', 'api_key', 'run', 'delegation', 'job');
  IF caller_tenant IS NULL THEN
    RETURN;
  END IF;
  RETURN QUERY
    SELECT m.id, m.user_id, m.role, u.email, u.name, u.language
      FROM oaf.memberships m
      JOIN m01_identity.users u ON u.id = m.user_id
     WHERE m.tenant_id = caller_tenant
     ORDER BY m.id;
END
$$""",
    # A7: every membership of the session's own user, with each tenant's state, so a deleted
    # workspace can be offered for restore. Sessions only: the subject is a user.
    """CREATE FUNCTION oaf.my_memberships()
RETURNS TABLE (membership_id uuid, tenant_id uuid, role text, tenant_state text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_user uuid;
BEGIN
  SELECT c.subject_id INTO caller_user
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind = 'session';
  IF caller_user IS NULL THEN
    RETURN;
  END IF;
  RETURN QUERY
    SELECT m.id, m.tenant_id, m.role, l.state
      FROM oaf.memberships m
      LEFT JOIN oaf.tenant_links l ON l.tenant_id = m.tenant_id
     WHERE m.user_id = caller_user
     ORDER BY m.id;
END
$$""",
    # A8: the self-deletion transaction's last step (ADR 0006 A6): every credential of the
    # caller's derived tenant, and every delegation it holds into another, revoked; every
    # unfinished job cancelled. Refused unless the tenant's authority link already shows it
    # deleted in this transaction's view.
    """CREATE FUNCTION oaf.revoke_tenant_credentials() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_tenant uuid;
BEGIN
  SELECT c.tenant_id INTO caller_tenant
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind = 'session';
  IF caller_tenant IS NULL THEN
    RAISE EXCEPTION 'revoke_tenant_credentials: no session for the current tenant'
      USING ERRCODE = '42501';
  END IF;
  PERFORM 1 FROM oaf.tenant_links l WHERE l.tenant_id = caller_tenant AND l.state = 'deleted';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'revoke_tenant_credentials: the tenant is not being deleted'
      USING ERRCODE = '42501';
  END IF;
  UPDATE oaf.credentials SET revoked = true
   WHERE (tenant_id = caller_tenant OR acting_tenant_id = caller_tenant) AND NOT revoked;
  UPDATE oaf.jobs SET state = 'cancelled'
   WHERE tenant_id = caller_tenant AND state IN ('queued', 'taken');
END
$$""",
    # A11 (ADR 0009 point 9): every session of one user, in every tenant. oaf-auth only, which is
    # trusted for the user id as it is for oaf.mint_session. Returns how many it revoked.
    """CREATE FUNCTION oaf.revoke_all_sessions(p_user uuid) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  revoked_count integer;
BEGIN
  IF p_user IS NULL THEN
    RAISE EXCEPTION 'revoke_all_sessions: invalid argument' USING ERRCODE = '22023';
  END IF;
  UPDATE oaf.credentials SET revoked = true
   WHERE kind = 'session' AND subject_id = p_user AND NOT revoked;
  GET DIAGNOSTICS revoked_count = ROW_COUNT;
  RETURN revoked_count;
END
$$""",
    # A22 (rulings R16, R21, R34, R39): the buyer's first key, keyed on the `create` lifecycle row
    # by `publisher` of this transaction: admin role, self-rotating, expiring at the installation's
    # buyer first-key lifetime and never more than one year. The value is returned once.
    """CREATE FUNCTION oaf.mint_buyer_api_key(p_lifecycle uuid)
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
  bearer := replace(gen_random_uuid()::text, '-', '') || replace(gen_random_uuid()::text, '-', '');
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
$$""",
    # A24 (rulings R16, R21): the owner's login to undo a deletion. Refused unless the membership
    # is the user's, its role is owner, and the authority link shows the tenant deleted with its
    # grace still running. Marked `restore` so the resolver admits it to restore and reads only.
    """CREATE FUNCTION oaf.mint_restore_session(p_user uuid, p_hash text, p_membership uuid)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
  new_id uuid;
BEGIN
  IF p_user IS NULL OR p_membership IS NULL
     OR p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'mint_restore_session: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT m.tenant_id INTO target
    FROM oaf.memberships m
    JOIN oaf.tenant_links l ON l.tenant_id = m.tenant_id
   WHERE m.id = p_membership
     AND m.user_id = p_user
     AND m.role = 'owner'
     AND l.state = 'deleted'
     AND l.purge_after > now();
  IF target IS NULL THEN
    RAISE EXCEPTION 'mint_restore_session: not an owner of a workspace in its grace'
      USING ERRCODE = '42501';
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
$$""",
    # A40 (M02 OQ 4): a support-grant delegation. Buyer and publisher come from the grant's
    # authority row; refused unless it is approved, unexpired and the caller's derived tenant is
    # its publisher. Expiry: 15 minutes (M02 OQ 7), capped at the grant's. Returns the buyer.
    """CREATE FUNCTION oaf.mint_delegation_for_grant(p_hash text, p_grant uuid) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  publisher uuid;
  buyer uuid;
  grant_expiry timestamptz;
BEGIN
  IF p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$' OR p_grant IS NULL THEN
    RAISE EXCEPTION 'mint_delegation_for_grant: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT c.tenant_id INTO publisher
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
    INSERT INTO oaf.credentials (hash, tenant_id, kind, acting_tenant_id, expires_at)
    VALUES (p_hash, buyer, 'delegation', publisher,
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
    """CREATE FUNCTION oaf.mint_install_delegation(p_hash text, p_buyer uuid) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  publisher uuid;
  new_installation uuid;
BEGIN
  IF p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$' OR p_buyer IS NULL THEN
    RAISE EXCEPTION 'mint_install_delegation: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT c.tenant_id INTO publisher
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
    INSERT INTO oaf.credentials (hash, tenant_id, kind, acting_tenant_id, expires_at)
    VALUES (p_hash, p_buyer, 'delegation', publisher, now() + interval '15 minutes');
    INSERT INTO oaf.credential_grants (credential_hash, installation_id)
    VALUES (p_hash, new_installation);
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'mint_install_delegation: that credential already exists'
      USING ERRCODE = '23505';
  END;
  RETURN new_installation;
END
$$""",
    # A42: exactly one of an installation or a support grant; every delegation for it revoked at
    # once. Refused unless the caller's derived tenant is that installation's or grant's buyer or
    # publisher. Returns how many it revoked.
    """CREATE FUNCTION oaf.revoke_delegations(p_installation uuid, p_grant uuid) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_tenant uuid;
  revoked_count integer;
BEGIN
  IF (p_installation IS NULL) = (p_grant IS NULL) THEN
    RAISE EXCEPTION 'revoke_delegations: exactly one of installation and grant'
      USING ERRCODE = '22023';
  END IF;
  SELECT c.tenant_id INTO caller_tenant
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind IN ('session', 'api_key');
  IF caller_tenant IS NULL THEN
    RAISE EXCEPTION 'revoke_delegations: no member credential' USING ERRCODE = '42501';
  END IF;
  IF p_installation IS NOT NULL THEN
    PERFORM 1 FROM oaf.installations i
      WHERE i.installation_id = p_installation
        AND caller_tenant IN (i.tenant_id, i.publisher_tenant_id);
  ELSE
    PERFORM 1 FROM oaf.support_grant_links g
      WHERE g.grant_id = p_grant AND caller_tenant IN (g.buyer_id, g.publisher_id);
  END IF;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'revoke_delegations: not a party to it' USING ERRCODE = '42501';
  END IF;
  UPDATE oaf.credentials c SET revoked = true
   WHERE c.kind = 'delegation' AND NOT c.revoked
     AND c.hash IN (SELECT g.credential_hash FROM oaf.credential_grants g
                     WHERE g.installation_id = p_installation OR g.support_grant_id = p_grant);
  GET DIAGNOSTICS revoked_count = ROW_COUNT;
  RETURN revoked_count;
END
$$""",
    # A44 (ruling R21): inside M2's cross-tenant deletion. The target is read from a `delete`
    # lifecycle row of this transaction, never from ctx, and is never the caller's own tenant.
    """CREATE FUNCTION oaf.revoke_tenant_credentials_for(p_lifecycle uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
BEGIN
  SELECT l.target_tenant_id INTO target
    FROM oaf.lifecycle_ops l
   WHERE l.id = p_lifecycle
     AND l.op = 'delete'
     AND l.txid = pg_current_xact_id();
  IF target IS NULL THEN
    RAISE EXCEPTION 'revoke_tenant_credentials_for: not a delete row of this transaction'
      USING ERRCODE = '42501';
  END IF;
  IF target IS NOT DISTINCT FROM oaf.current_tenant() THEN
    RAISE EXCEPTION 'revoke_tenant_credentials_for: the caller''s own tenant'
      USING ERRCODE = '42501';
  END IF;
  UPDATE oaf.credentials SET revoked = true
   WHERE (tenant_id = target OR acting_tenant_id = target) AND NOT revoked;
  UPDATE oaf.jobs SET state = 'cancelled'
   WHERE tenant_id = target AND state IN ('queued', 'taken');
END
$$""",
    # A45: the grace-end purge of the tenant's rows in M1's `oaf` tables (M02 *Grace-end purge*
    # step 3), maintenance only, refused unless M2 has claimed the tenant's purge.
    """CREATE FUNCTION oaf.purge_tenant_authority_rows(p_tenant uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'purge_tenant_authority_rows: the purge is not claimed'
      USING ERRCODE = '42501';
  END IF;
  DELETE FROM oaf.credential_grants g
   WHERE g.installation_id IN (SELECT i.installation_id FROM oaf.installations i
                                WHERE p_tenant IN (i.tenant_id, i.publisher_tenant_id))
      OR g.support_grant_id IN (SELECT s.grant_id FROM oaf.support_grant_links s
                                 WHERE p_tenant IN (s.buyer_id, s.publisher_id));
  DELETE FROM oaf.credentials c
   WHERE c.tenant_id = p_tenant OR c.acting_tenant_id = p_tenant;
  DELETE FROM oaf.memberships m WHERE m.tenant_id = p_tenant;
  DELETE FROM oaf.jobs j WHERE j.tenant_id = p_tenant;
  DELETE FROM oaf.installations i WHERE p_tenant IN (i.tenant_id, i.publisher_tenant_id);
  DELETE FROM oaf.broker_tokens b WHERE b.tenant_id = p_tenant;
  DELETE FROM oaf.support_grant_links s WHERE p_tenant IN (s.buyer_id, s.publisher_id);
  DELETE FROM oaf.lifecycle_ops l WHERE l.target_tenant_id = p_tenant;
  DELETE FROM oaf.tenant_links t WHERE t.tenant_id = p_tenant;
END
$$""",
    # A46 (ruling R21; minor m4): true only for a live session whose subject is an installation
    # operator. It does not check a recent second factor (minor m11): require_operator does.
    """CREATE FUNCTION oaf.current_credential_is_operator() RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN EXISTS (
    SELECT 1
      FROM oaf.credentials c
      JOIN m01_identity.operators o ON o.user_id = c.subject_id
     WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
       AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
       AND NOT c.revoked
       AND (c.expires_at IS NULL OR c.expires_at > now())
       AND c.kind = 'session'
       AND c.auth_method IS DISTINCT FROM 'restore');
END
$$""",
    # A92 (ruling R38; minor m-D): one event job per consumer and event. The tenant comes from the
    # calling module definer, which read it from its own event row; only those definers' owners
    # may execute this. Returns the job's id, the first time or again.
    """CREATE FUNCTION oaf.enqueue_event_job_row(p_tenant uuid, p_consumer text, p_event uuid)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  job uuid;
BEGIN
  IF p_tenant IS NULL OR p_event IS NULL
     OR p_consumer IS NULL OR p_consumer NOT IN ('m06', 'm08', 'm13', 'm14', 'm15') THEN
    RAISE EXCEPTION 'enqueue_event_job_row: invalid argument' USING ERRCODE = '22023';
  END IF;
  job := gen_random_uuid();
  INSERT INTO oaf.jobs (id, tenant_id, kind, consumer, event_id)
  VALUES (job, p_tenant, 'event', p_consumer, p_event)
  ON CONFLICT DO NOTHING;
  IF FOUND THEN
    RETURN job;
  END IF;
  SELECT j.id INTO job FROM oaf.jobs j
   WHERE j.consumer = p_consumer AND j.event_id = p_event AND j.tenant_id = p_tenant;
  IF job IS NULL THEN
    RAISE EXCEPTION 'enqueue_event_job_row: that event is queued for another tenant'
      USING ERRCODE = '42501';
  END IF;
  RETURN job;
END
$$""",
    # A76 (rulings R33, R38): M1's events after a cursor: ids, types and the allowlisted id fields
    # only, never a payload body.
    """CREATE FUNCTION m01_identity.read_outbox(p_after bigint, p_limit integer)
RETURNS TABLE (id bigint, event_id uuid, tenant_id uuid, type text, ids jsonb)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_after IS NULL OR p_limit IS NULL OR p_limit < 1 OR p_limit > 1000 THEN
    RAISE EXCEPTION 'read_outbox: invalid argument' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY
    SELECT o.id, o.event_id, o.tenant_id, o.type,
           COALESCE((SELECT jsonb_object_agg(e.key, e.value)
                       FROM jsonb_each(o.payload) e
                      WHERE e.key IN ('user_id', 'membership_id', 'invitation_id', 'team_id',
                                      'api_key_id', 'run_id')
                        AND jsonb_typeof(e.value) = 'string'), '{}'::jsonb)
      FROM m01_identity.outbox o
     WHERE o.id > p_after
     ORDER BY o.id
     LIMIT p_limit;
END
$$""",
    # A77 (rulings R33, R38): one job for this consumer and event; the tenant from M1's own event
    # row, never from the consumer.
    """CREATE FUNCTION m01_identity.enqueue_event_job(p_event uuid, p_consumer text) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  event_tenant uuid;
BEGIN
  SELECT o.tenant_id INTO event_tenant FROM m01_identity.outbox o WHERE o.event_id = p_event;
  IF event_tenant IS NULL THEN
    RAISE EXCEPTION 'enqueue_event_job: no such event' USING ERRCODE = 'P0002';
  END IF;
  RETURN oaf.enqueue_event_job_row(event_tenant, p_consumer, p_event);
END
$$""",
    # The grace-end purge of this module's tenant rows (ruling R16; M02 *Grace-end purge* step 2),
    # maintenance only, refused unless M2 has claimed the tenant's purge. Owned by the purge owner,
    # which bypasses the tenant wall: the maintenance call carries no tenant credential.
    """CREATE FUNCTION m01_identity.purge_tenant_rows(p_tenant uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'purge_tenant_rows: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m01_identity.shares s WHERE s.tenant_id = p_tenant;
  DELETE FROM m01_identity.resources r WHERE r.tenant_id = p_tenant;
  DELETE FROM m01_identity.team_members t WHERE t.tenant_id = p_tenant;
  DELETE FROM m01_identity.teams t WHERE t.tenant_id = p_tenant;
  DELETE FROM m01_identity.invitations i WHERE i.tenant_id = p_tenant;
  DELETE FROM m01_identity.api_keys k WHERE k.tenant_id = p_tenant;
  DELETE FROM m01_identity.run_scopes r WHERE r.tenant_id = p_tenant;
  DELETE FROM m01_identity.tenant_auth_policy p WHERE p.tenant_id = p_tenant;
  DELETE FROM m01_identity.outbox o WHERE o.tenant_id = p_tenant;
END
$$""",
)

# Signatures, for the grants and owner changes below.
CREATE_OWNER = "oaf.create_owner_membership(uuid)"
EVENT_JOB_ROW = "oaf.enqueue_event_job_row(uuid, text, uuid)"
SIGNATURES = (
    CREATE_OWNER,
    "oaf.set_member_role(uuid, text)",
    "oaf.remove_membership(uuid)",
    "oaf.member_profiles()",
    "oaf.my_memberships()",
    "oaf.revoke_tenant_credentials()",
    "oaf.revoke_all_sessions(uuid)",
    "oaf.mint_buyer_api_key(uuid)",
    "oaf.mint_restore_session(uuid, text, uuid)",
    "oaf.mint_delegation_for_grant(text, uuid)",
    "oaf.mint_install_delegation(text, uuid)",
    "oaf.revoke_delegations(uuid, uuid)",
    "oaf.revoke_tenant_credentials_for(uuid)",
    "oaf.purge_tenant_authority_rows(uuid)",
    "oaf.current_credential_is_operator()",
    EVENT_JOB_ROW,
    f"{SCHEMA}.read_outbox(bigint, integer)",
    f"{SCHEMA}.enqueue_event_job(uuid, text)",
    f"{SCHEMA}.purge_tenant_rows(uuid)",
)

GRANTS = (
    # The default privileges already withhold EXECUTE from PUBLIC; said again for each definer.
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    f"GRANT EXECUTE ON FUNCTION {CREATE_OWNER} TO oaf_tenancy",
    "GRANT EXECUTE ON FUNCTION oaf.set_member_role(uuid, text) TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.remove_membership(uuid) TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.member_profiles() TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.my_memberships() TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.revoke_tenant_credentials() TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.revoke_all_sessions(uuid) TO oaf_auth",
    "GRANT EXECUTE ON FUNCTION oaf.mint_buyer_api_key(uuid) TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.mint_restore_session(uuid, text, uuid) TO oaf_auth",
    "GRANT EXECUTE ON FUNCTION oaf.mint_delegation_for_grant(text, uuid) TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.mint_install_delegation(text, uuid) TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.revoke_delegations(uuid, uuid) TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.revoke_tenant_credentials_for(uuid) TO oaf_tenancy",
    "GRANT EXECUTE ON FUNCTION oaf.purge_tenant_authority_rows(uuid) TO oaf_maint",
    "GRANT EXECUTE ON FUNCTION oaf.current_credential_is_operator() "
    "TO oaf_app, oaf_auth, oaf_tenancy",
    f"GRANT EXECUTE ON FUNCTION {EVENT_JOB_ROW} TO {PHASE1_EVENT_JOB_OWNERS}",
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.read_outbox(bigint, integer) TO oaf_app, oaf_worker",
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.enqueue_event_job(uuid, text) TO oaf_app, oaf_worker",
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.purge_tenant_rows(uuid) TO oaf_maint",
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_worker",
    # What each owner role's bodies need, and nothing else.
    "GRANT USAGE ON SCHEMA oaf TO oaf_tenancy, oaf_crossmint, oaf_operator_check, oaf_purge, "
    f"{EVENT_JOBS}",
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_crossmint, oaf_operator_check, oaf_purge, "
    f"{READER}, {EVENT_JOBS}",
    # oaf_minting: A3, A24, A40, A41 and A92 (on top of the baseline's grants).
    "GRANT INSERT ON oaf.memberships, oaf.installations TO oaf_minting",
    "GRANT SELECT ON oaf.lifecycle_ops, oaf.tenant_links, oaf.support_grant_links TO oaf_minting",
    # oaf_crossmint (M01 section 1): A22 alone.
    f"GRANT INSERT ON oaf.credentials, {SCHEMA}.api_keys TO oaf_crossmint",
    f"GRANT SELECT ON oaf.lifecycle_ops, {SCHEMA}.installation_auth_settings TO oaf_crossmint",
    # oaf_operator_check (minor m4): A46 alone.
    f"GRANT SELECT ON oaf.credentials, {SCHEMA}.operators TO oaf_operator_check",
    # The purge owner: this module's tenant rows, for its purge_tenant_rows alone.
    "GRANT SELECT, DELETE ON "
    + ", ".join(
        f"{SCHEMA}.{t}"
        for t in (
            "shares",
            "resources",
            "team_members",
            "teams",
            "invitations",
            "api_keys",
            "run_scopes",
            "tenant_auth_policy",
            "outbox",
        )
    )
    + " TO oaf_purge",
    # The outbox reader and the event-job owner (ruling R38): the outbox, and A92.
    f"GRANT SELECT ON {SCHEMA}.outbox TO {READER}, {EVENT_JOBS}",
)

# Hand each definer to its owner role: the baseline's momentary grant, taken back at once.
_OWNER_ROLES = f"oaf_minting, oaf_crossmint, oaf_operator_check, oaf_purge, {READER}, {EVENT_JOBS}"
OWNERS = (
    f"GRANT {_OWNER_ROLES} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_minting, oaf_crossmint, oaf_operator_check",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_purge, {READER}, {EVENT_JOBS}",
    f"ALTER FUNCTION {CREATE_OWNER} OWNER TO oaf_minting",
    "ALTER FUNCTION oaf.mint_buyer_api_key(uuid) OWNER TO oaf_crossmint",
    "ALTER FUNCTION oaf.mint_restore_session(uuid, text, uuid) OWNER TO oaf_minting",
    "ALTER FUNCTION oaf.mint_delegation_for_grant(text, uuid) OWNER TO oaf_minting",
    "ALTER FUNCTION oaf.mint_install_delegation(text, uuid) OWNER TO oaf_minting",
    "ALTER FUNCTION oaf.current_credential_is_operator() OWNER TO oaf_operator_check",
    f"ALTER FUNCTION {EVENT_JOB_ROW} OWNER TO oaf_minting",
    f"ALTER FUNCTION {SCHEMA}.read_outbox(bigint, integer) OWNER TO {READER}",
    f"ALTER FUNCTION {SCHEMA}.enqueue_event_job(uuid, text) OWNER TO {EVENT_JOBS}",
    f"ALTER FUNCTION {SCHEMA}.purge_tenant_rows(uuid) OWNER TO oaf_purge",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_minting, oaf_crossmint, oaf_operator_check",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_purge, {READER}, {EVENT_JOBS}",
    f"REVOKE {_OWNER_ROLES} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*DEFINERS, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
