# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M2's create, read, suspend and operator definers (A56-A60, A64-A66, A78, A76, A77).

Ruling R21: a definer owned by the table owner still sees only the caller's derived tenant under
FORCE row-level security, so every M2 operation that touches **another** tenant's rows runs through
a function in this schema owned by ``oaf_tenancy``, which is ``NOLOGIN BYPASSRLS`` and limited by
grants. Eleven of them land here; the deletion transaction (oaf-api#124) and the support grants
(oaf-api#126) bring the rest.

**The R21 steps are an order, and every body below runs them in it.**

0. **The kind check** (ruling R35, contracts README C61). C61 refuses ``delegation``, ``run``,
   ``job``, ``broker``, ``approval_link`` and ``file_link``. Each body states instead the
   *allowlist* the definer table admits, which refuses those six and also every kind invented
   later: a new credential kind reaches no definer here until somebody adds it by name. Sign-up
   admits **no** kind at all -- ``oaf.current_credential_kind()`` must be NULL, so a caller holding
   any live credential cannot create a tenant.
1. **Verify the caller** against ``oaf.tenant_links``, which is outside the wall: the caller's
   derived tenant is the target's ``parent_id``, or ``oaf.current_credential_is_operator()``, or
   (sign-up only) the calling role is ``oaf_auth`` or a setup token passes.
2. **Take the target from the verified row.** An argument only selects which row to look at.
   Every body here re-reads the id it writes to out of the row it verified, and each of the five
   definers that take a target refuses a target equal to the caller's derived tenant.
3. **The lifecycle row.** ``oaf.lifecycle_ops`` carries ``op IN ('create', 'delete', 'restore')``,
   so only the two creating definers write one; a suspension is not one of those operations and
   writes none. Its id is what M3's and M1's ``..._for`` definers read the target from.
4. **Keep ``oaf.tenant_links`` in step and write the outbox in the same transaction**, and return
   lifecycle fields only.

**Who the event says acted.** These rows are written inside a definer, so the module's own code
never runs the insert and the HTTP actor it would pass is not available here: a definer can see its
caller's credential and nothing else. ``actor_kind`` and ``actor_id`` therefore name **the authority
the body verified in step 1** -- the credential kind and the acting tenant -- which is what an audit
of a cross-tenant step needs. Sign-up has no credential and no acting tenant, so it names its ``by``
and the owner user it was handed.

**The operator's five columns.** A64-A66 return ``id``, ``name``, ``kind``, ``state`` and
``created_at`` and nothing else, the list M02 section 2 enumerates for them. That is narrower than
the state the publisher definers return, which also carries ``is_publisher`` and ``purge_after``:
an operator acts on a workspace's lifecycle and reads none of its data, including the two fields
that would say whether it sells and when it will be purged.

**One call is late-bound.** ``oaf.check_setup_token(text)`` is A33 and arrives with M17's work
(oaf-api#18). plpgsql resolves a function name when the statement runs, so this migration creates
cleanly and the sign-up path, which never reaches that call, works today. A first-admin caller that
presents no token is refused ``42501`` by the check above it; one that presents a token is refused
by Postgres for want of the function, which is the safe direction and is asserted as such rather
than left to be discovered.

Each definer is written out whole in one **plain** string literal, not an f-string, because the
guard reads its expected body out of this file's own text: it walks the string constants of the
parsed module, and an f-string is a different node whose pieces are fragments, so a definition
built by interpolation is read as a definition in the wrong shape and the file is refused. The
schema name is therefore written out inside those eleven strings, and the two role names below
stay interpolated, where nothing reads them back.

A failure a caller maps to an M02 error code is raised with that code as the message and
SQLSTATE ``P0001``; an authorisation failure that is not a contract code raises ``42501``, as A111's
setup-token refusal does. No message quotes a row of another tenant.
"""

from alembic import op

revision = "0002_tenancy_definers"
down_revision = "0001_tenancy"
branch_labels = None
depends_on = None

SCHEMA = "m02_tenancy"
# Built from the module name rather than written out: the data-access lint reads a literal role
# name carrying another module's schema prefix as a foreign-schema reference (oaf-api#106, still
# open as oaf-api#147). A78's owner, and the event-job owner of A77.
READER = f"{SCHEMA}_outbox_reader"
EVENT_JOBS = f"{SCHEMA}_event_jobs"

DEFINERS: tuple[str, ...] = (
    # A56 (R21, R36, C61): sign-up and the first admin. No credential exists yet, so step 0 admits
    # no kind at all and step 1 falls to the calling role or the setup token. The tenant id is
    # generated in here and never taken from input, so no caller can choose which tenant it is
    # creating -- which is also why a tombstoned id is a refusal rather than a retry: a collision
    # with a purged tenant would mean gen_random_uuid() repeated itself, and quietly drawing again
    # would hide that.
    """CREATE FUNCTION m02_tenancy.create_personal_tenant(p_name text, p_language text,
                                                 p_owner_user uuid, p_setup_token text)
RETURNS TABLE (tenant_id uuid, lifecycle_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  new_tenant uuid;
  new_op uuid;
  by_name text;
BEGIN
  IF oaf.current_credential_kind() IS NOT NULL THEN
    RAISE EXCEPTION 'create_personal_tenant: a credential is presented' USING ERRCODE = '42501';
  END IF;
  IF session_user = 'oaf_auth' THEN
    by_name := 'signup';
  ELSIF p_setup_token IS NULL THEN
    RAISE EXCEPTION 'create_personal_tenant: no setup token' USING ERRCODE = '42501';
  ELSIF oaf.check_setup_token(p_setup_token) THEN
    by_name := 'setup';
  ELSE
    RAISE EXCEPTION 'create_personal_tenant: the setup token is not valid' USING ERRCODE = '42501';
  END IF;
  IF p_owner_user IS NULL OR p_name IS NULL OR p_language IS NULL THEN
    RAISE EXCEPTION 'create_personal_tenant: invalid argument' USING ERRCODE = '22023';
  END IF;
  new_tenant := gen_random_uuid();
  IF COALESCE(oaf.tenant_id_tombstoned(new_tenant), true) THEN
    RAISE EXCEPTION 'tenant.id_tombstoned' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO m02_tenancy.tenants (id, name, kind, default_language)
  VALUES (new_tenant, p_name, 'standard', p_language);
  INSERT INTO oaf.tenant_links (tenant_id, state) VALUES (new_tenant, 'active');
  INSERT INTO oaf.lifecycle_ops (target_tenant_id, op, "by", owner_user_id, key_state)
  VALUES (new_tenant, 'create', by_name, p_owner_user,
          CASE WHEN by_name = 'signup' THEN 'pending_key' END)
  RETURNING id INTO new_op;
  PERFORM oaf.create_owner_membership(new_op);
  INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
  VALUES (gen_random_uuid(), new_tenant, 'tenancy.tenant.created', by_name,
          p_owner_user::text,
          jsonb_build_object('tenant_id', new_tenant, 'kind', 'standard',
                             'parent_id', NULL, 'language', p_language));
  RETURN QUERY SELECT new_tenant, new_op;
END
$$""",
    # A57 (R21, R34, C61): a buyer under the caller's own publisher tenant. The parent is read from
    # the caller's verified oaf.tenant_links row, so there is no argument naming a parent and no way
    # to hang a buyer under somebody else. A buyer may not have children, which closes the tree at
    # one level; the tenants table's own CHECK cannot see another row and so cannot say this.
    """CREATE FUNCTION m02_tenancy.create_buyer_tenant(p_name text, p_language text)
RETURNS TABLE (tenant_id uuid, lifecycle_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  caller_publisher boolean;
  caller_parent uuid;
  caller_state text;
  new_tenant uuid;
  new_op uuid;
BEGIN
  IF NOT COALESCE(oaf.current_credential_kind() IN ('session', 'api_key'), false) THEN
    RAISE EXCEPTION 'create_buyer_tenant: credential kind not admitted' USING ERRCODE = '42501';
  END IF;
  caller := oaf.current_tenant();
  IF caller IS NULL THEN
    RAISE EXCEPTION 'create_buyer_tenant: no derived tenant' USING ERRCODE = '42501';
  END IF;
  -- FOR UPDATE, not a plain read. Measured without it: a second session suspended this
  -- publisher and held the change uncommitted, this body read the older committed row, and a
  -- buyer was created under a publisher that was suspended by the time both had committed.
  -- Under the lock this statement waits for that session and then sees its result.
  SELECT l.is_publisher, l.parent_id, l.state
    INTO caller_publisher, caller_parent, caller_state
    FROM oaf.tenant_links l WHERE l.tenant_id = caller
   FOR UPDATE;
  IF caller_parent IS NOT NULL THEN
    RAISE EXCEPTION 'tenant.buyer_cannot_have_children' USING ERRCODE = 'P0001';
  END IF;
  IF NOT COALESCE(caller_publisher, false) THEN
    RAISE EXCEPTION 'tenant.not_publisher' USING ERRCODE = 'P0001';
  END IF;
  IF caller_state IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'tenant.suspended' USING ERRCODE = 'P0001';
  END IF;
  IF p_name IS NULL OR p_language IS NULL THEN
    RAISE EXCEPTION 'create_buyer_tenant: invalid argument' USING ERRCODE = '22023';
  END IF;
  new_tenant := gen_random_uuid();
  IF COALESCE(oaf.tenant_id_tombstoned(new_tenant), true) THEN
    RAISE EXCEPTION 'tenant.id_tombstoned' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO m02_tenancy.tenants (id, name, kind, parent_id, default_language)
  VALUES (new_tenant, p_name, 'buyer', caller, p_language);
  INSERT INTO oaf.tenant_links (tenant_id, parent_id, state)
  VALUES (new_tenant, caller, 'active');
  INSERT INTO oaf.lifecycle_ops (target_tenant_id, op, "by")
  VALUES (new_tenant, 'create', 'publisher')
  RETURNING id INTO new_op;
  INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
  VALUES (gen_random_uuid(), new_tenant, 'tenancy.tenant.created',
          oaf.current_credential_kind(), caller::text,
          jsonb_build_object('tenant_id', new_tenant, 'kind', 'buyer',
                             'parent_id', caller, 'language', p_language));
  RETURN QUERY SELECT new_tenant, new_op;
END
$$""",
    # A58 (R21, C61): the caller's own children, keyset paged on the id. The cursor is the last id
    # of the previous page; a cursor that is not a uuid is refused rather than read as the start of
    # the list, which is what would quietly hand a caller page one again.
    """CREATE FUNCTION m02_tenancy.list_buyer_tenants(p_after text, p_limit integer, p_state text)
RETURNS TABLE (id uuid, name text, kind text, state text, is_publisher boolean,
               has_parent boolean, purge_after timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  cursor_id uuid;
BEGIN
  IF NOT COALESCE(oaf.current_credential_kind() IN ('session', 'api_key'), false) THEN
    RAISE EXCEPTION 'list_buyer_tenants: credential kind not admitted' USING ERRCODE = '42501';
  END IF;
  caller := oaf.current_tenant();
  IF caller IS NULL THEN
    RAISE EXCEPTION 'list_buyer_tenants: no derived tenant' USING ERRCODE = '42501';
  END IF;
  IF p_after IS NOT NULL THEN
    BEGIN
      cursor_id := p_after::uuid;
    EXCEPTION WHEN invalid_text_representation THEN
      RAISE EXCEPTION 'request.bad_cursor' USING ERRCODE = 'P0001';
    END;
  END IF;
  IF p_state IS NOT NULL AND p_state NOT IN ('active', 'suspended', 'deleted') THEN
    RAISE EXCEPTION 'tenant.invalid_state' USING ERRCODE = 'P0001';
  END IF;
  RETURN QUERY
    SELECT t.id, t.name, t.kind, t.state, t.is_publisher, t.parent_id IS NOT NULL, t.purge_after
      FROM m02_tenancy.tenants t
      JOIN oaf.tenant_links l ON l.tenant_id = t.id
     WHERE l.parent_id = caller
       AND t.id <> caller
       AND (cursor_id IS NULL OR t.id > cursor_id)
       AND (p_state IS NULL OR t.state = p_state)
     ORDER BY t.id
     LIMIT LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200);
END
$$""",
    # A59 (R21, C61, ruled 2026-11-01): one of the caller's own children. Any other id answers
    # tenant.not_found -- the same answer for a tenant that does not exist, one that is not this
    # caller's child, and the caller itself. Distinguishing them would tell a publisher whether a
    # workspace it cannot see exists, which is a fact about another tenant.
    """CREATE FUNCTION m02_tenancy.get_buyer_tenant(p_buyer uuid)
RETURNS TABLE (id uuid, name text, kind text, state text, is_publisher boolean,
               has_parent boolean, purge_after timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  target uuid;
BEGIN
  IF NOT COALESCE(oaf.current_credential_kind() IN ('session', 'api_key'), false) THEN
    RAISE EXCEPTION 'get_buyer_tenant: credential kind not admitted' USING ERRCODE = '42501';
  END IF;
  caller := oaf.current_tenant();
  IF caller IS NULL THEN
    RAISE EXCEPTION 'get_buyer_tenant: no derived tenant' USING ERRCODE = '42501';
  END IF;
  SELECT l.tenant_id INTO target
    FROM oaf.tenant_links l
   WHERE l.tenant_id = p_buyer AND l.parent_id = caller AND l.tenant_id <> caller;
  IF target IS NULL THEN
    RAISE EXCEPTION 'tenant.not_found' USING ERRCODE = 'P0001';
  END IF;
  RETURN QUERY
    SELECT t.id, t.name, t.kind, t.state, t.is_publisher, t.parent_id IS NOT NULL, t.purge_after
      FROM m02_tenancy.tenants t WHERE t.id = target;
END
$$""",
    # A60 (R21, C61): the publisher suspends or reactivates one of its own buyers. Reactivation is
    # refused when the operator was the one who suspended it, so a publisher cannot undo an
    # installation-level suspension of its buyer. suspended_by is written 'publisher' here and is
    # what that refusal reads, so the two halves cannot drift apart.
    """CREATE FUNCTION m02_tenancy.set_buyer_suspended(p_buyer uuid, p_suspended boolean,
                                              p_reason text)
RETURNS TABLE (id uuid, name text, kind text, state text, is_publisher boolean,
               has_parent boolean, purge_after timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  target uuid;
  target_state text;
  by_whom text;
  tenant_row uuid;
BEGIN
  IF NOT COALESCE(oaf.current_credential_kind() IN ('session', 'api_key'), false) THEN
    RAISE EXCEPTION 'set_buyer_suspended: credential kind not admitted' USING ERRCODE = '42501';
  END IF;
  IF p_suspended IS NULL THEN
    RAISE EXCEPTION 'set_buyer_suspended: invalid argument' USING ERRCODE = '22023';
  END IF;
  caller := oaf.current_tenant();
  IF caller IS NULL THEN
    RAISE EXCEPTION 'set_buyer_suspended: no derived tenant' USING ERRCODE = '42501';
  END IF;
  IF p_buyer = caller THEN
    RAISE EXCEPTION 'set_buyer_suspended: the target is the caller' USING ERRCODE = '42501';
  END IF;
  SELECT l.tenant_id, l.state, l.suspended_by INTO target, target_state, by_whom
    FROM oaf.tenant_links l WHERE l.tenant_id = p_buyer FOR UPDATE;
  IF target IS NULL THEN
    RAISE EXCEPTION 'tenant.not_found' USING ERRCODE = 'P0001';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM oaf.tenant_links l
                  WHERE l.tenant_id = target AND l.parent_id = caller) THEN
    RAISE EXCEPTION 'tenant.not_parent' USING ERRCODE = 'P0001';
  END IF;
  -- The tenants row is locked too, and its absence is a refusal rather than an UPDATE that
  -- quietly touches nothing. Measured without this: with the authority row present and the
  -- tenants row gone, the link UPDATE and the outbox INSERT committed while the tenants UPDATE
  -- affected zero rows, so the two copies R21 step 4 keeps in step were left disagreeing. The
  -- lock order is the same in all three mutators here -- the authority row, then the tenants row
  -- -- so two of them cannot deadlock against each other.
  SELECT t.id INTO tenant_row FROM m02_tenancy.tenants t WHERE t.id = target FOR UPDATE;
  IF tenant_row IS NULL THEN
    RAISE EXCEPTION 'tenant.not_found' USING ERRCODE = 'P0001';
  END IF;
  IF target_state = 'deleted' THEN
    RAISE EXCEPTION 'tenant.invalid_state' USING ERRCODE = 'P0001';
  END IF;
  IF p_suspended THEN
    IF target_state = 'suspended' THEN
      RAISE EXCEPTION 'tenant.invalid_state' USING ERRCODE = 'P0001';
    END IF;
    UPDATE m02_tenancy.tenants t
       SET state = 'suspended', suspended_at = now(), suspended_by = 'publisher'
     WHERE t.id = target;
    UPDATE oaf.tenant_links l
       SET state = 'suspended', suspended_by = 'publisher' WHERE l.tenant_id = target;
  ELSE
    IF target_state <> 'suspended' THEN
      RAISE EXCEPTION 'tenant.invalid_state' USING ERRCODE = 'P0001';
    END IF;
    IF by_whom IS DISTINCT FROM 'publisher' THEN
      RAISE EXCEPTION 'tenant.suspended_by_operator' USING ERRCODE = 'P0001';
    END IF;
    UPDATE m02_tenancy.tenants t
       SET state = 'active', suspended_at = NULL, suspended_by = NULL WHERE t.id = target;
    UPDATE oaf.tenant_links l
       SET state = 'active', suspended_by = NULL WHERE l.tenant_id = target;
  END IF;
  INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
  VALUES (gen_random_uuid(), target,
          CASE WHEN p_suspended THEN 'tenancy.tenant.suspended'
               ELSE 'tenancy.tenant.reactivated' END,
          oaf.current_credential_kind(), caller::text,
          CASE WHEN p_suspended
               THEN jsonb_build_object('tenant_id', target, 'by', 'publisher',
                                       'reason', p_reason)
               ELSE jsonb_build_object('tenant_id', target, 'by', 'publisher') END);
  RETURN QUERY
    SELECT t.id, t.name, t.kind, t.state, t.is_publisher, t.parent_id IS NOT NULL, t.purge_after
      FROM m02_tenancy.tenants t WHERE t.id = target;
END
$$""",
    # A64 (R21, C61): the installation operator suspends or reactivates any workspace, including
    # one with no parent, and sets suspended_by = 'operator', which is what A60 reads to refuse a
    # publisher's reactivation. A session only: an operator acts as a person. Its own workspace is
    # refused as a target like every other target equal to the caller's derived tenant.
    """CREATE FUNCTION m02_tenancy.set_workspace_suspended_as_operator(p_workspace uuid,
                                                              p_suspended boolean, p_reason text)
RETURNS TABLE (id uuid, name text, kind text, state text, created_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
  target_state text;
  tenant_row uuid;
BEGIN
  IF oaf.current_credential_kind() IS DISTINCT FROM 'session'
     OR NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'set_workspace_suspended_as_operator: an operator session is required'
      USING ERRCODE = '42501';
  END IF;
  IF p_suspended IS NULL THEN
    RAISE EXCEPTION 'set_workspace_suspended_as_operator: invalid argument'
      USING ERRCODE = '22023';
  END IF;
  IF p_workspace IS NOT NULL AND p_workspace = oaf.current_tenant() THEN
    RAISE EXCEPTION 'set_workspace_suspended_as_operator: the target is the caller'
      USING ERRCODE = '42501';
  END IF;
  SELECT l.tenant_id, l.state INTO target, target_state
    FROM oaf.tenant_links l WHERE l.tenant_id = p_workspace FOR UPDATE;
  IF target IS NULL THEN
    RAISE EXCEPTION 'tenant.not_found' USING ERRCODE = 'P0001';
  END IF;
  SELECT t.id INTO tenant_row FROM m02_tenancy.tenants t WHERE t.id = target FOR UPDATE;
  IF tenant_row IS NULL THEN
    RAISE EXCEPTION 'tenant.not_found' USING ERRCODE = 'P0001';
  END IF;
  -- Written as plain booleans rather than one CASE: plpgsql reads an IF condition up to the
  -- first THEN, so a CASE inside one ends the statement early.
  IF target_state = 'deleted'
     OR (p_suspended AND target_state = 'suspended')
     OR (NOT p_suspended AND target_state <> 'suspended') THEN
    RAISE EXCEPTION 'tenant.invalid_state' USING ERRCODE = 'P0001';
  END IF;
  IF p_suspended THEN
    UPDATE m02_tenancy.tenants t
       SET state = 'suspended', suspended_at = now(), suspended_by = 'operator'
     WHERE t.id = target;
    UPDATE oaf.tenant_links l
       SET state = 'suspended', suspended_by = 'operator' WHERE l.tenant_id = target;
  ELSE
    UPDATE m02_tenancy.tenants t
       SET state = 'active', suspended_at = NULL, suspended_by = NULL WHERE t.id = target;
    UPDATE oaf.tenant_links l
       SET state = 'active', suspended_by = NULL WHERE l.tenant_id = target;
  END IF;
  INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
  VALUES (gen_random_uuid(), target,
          CASE WHEN p_suspended THEN 'tenancy.tenant.suspended'
               ELSE 'tenancy.tenant.reactivated' END,
          'session', oaf.current_tenant()::text,
          CASE WHEN p_suspended
               THEN jsonb_build_object('tenant_id', target, 'by', 'operator',
                                       'reason', p_reason)
               ELSE jsonb_build_object('tenant_id', target, 'by', 'operator') END);
  RETURN QUERY
    SELECT t.id, t.name, t.kind, t.state, t.created_at
      FROM m02_tenancy.tenants t WHERE t.id = target;
END
$$""",
    # A65 (R21, ruling R16, C61): only the operator decides that a workspace sells, because
    # is_publisher is what A57 verifies before it will create a buyer. The copy in
    # oaf.tenant_links is what M1's minting definers read, so both are written here together.
    """CREATE FUNCTION m02_tenancy.set_workspace_publisher_status(p_workspace uuid,
                                                         p_is_publisher boolean)
RETURNS TABLE (id uuid, name text, kind text, state text, created_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
  target_state text;
  target_kind text;
BEGIN
  IF oaf.current_credential_kind() IS DISTINCT FROM 'session'
     OR NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'set_workspace_publisher_status: an operator session is required'
      USING ERRCODE = '42501';
  END IF;
  IF p_is_publisher IS NULL THEN
    RAISE EXCEPTION 'set_workspace_publisher_status: invalid argument' USING ERRCODE = '22023';
  END IF;
  IF p_workspace IS NOT NULL AND p_workspace = oaf.current_tenant() THEN
    RAISE EXCEPTION 'set_workspace_publisher_status: the target is the caller'
      USING ERRCODE = '42501';
  END IF;
  SELECT l.tenant_id, l.state INTO target, target_state
    FROM oaf.tenant_links l WHERE l.tenant_id = p_workspace FOR UPDATE;
  IF target IS NULL THEN
    RAISE EXCEPTION 'tenant.not_found' USING ERRCODE = 'P0001';
  END IF;
  -- Locked, and its kind read from the same statement. Measured with an unlocked read and no
  -- existence check: a missing tenants row made target_kind NULL, so
  -- `p_is_publisher AND target_kind = 'buyer'` was NULL rather than true, the guard fell through,
  -- and the call made an orphaned authority row a publisher and wrote the event for it.
  SELECT t.kind INTO target_kind FROM m02_tenancy.tenants t WHERE t.id = target FOR UPDATE;
  IF target_kind IS NULL THEN
    RAISE EXCEPTION 'tenant.not_found' USING ERRCODE = 'P0001';
  END IF;
  IF target_state = 'deleted' THEN
    RAISE EXCEPTION 'tenant.invalid_state' USING ERRCODE = 'P0001';
  END IF;
  IF p_is_publisher AND target_kind = 'buyer' THEN
    RAISE EXCEPTION 'tenant.invalid_state' USING ERRCODE = 'P0001';
  END IF;
  UPDATE m02_tenancy.tenants t SET is_publisher = p_is_publisher WHERE t.id = target;
  UPDATE oaf.tenant_links l SET is_publisher = p_is_publisher WHERE l.tenant_id = target;
  INSERT INTO m02_tenancy.outbox (id, tenant_id, type, actor_kind, actor_id, payload)
  VALUES (gen_random_uuid(), target, 'tenancy.tenant.publisher_status_changed',
          'session', oaf.current_tenant()::text,
          jsonb_build_object('tenant_id', target, 'is_publisher', p_is_publisher));
  RETURN QUERY
    SELECT t.id, t.name, t.kind, t.state, t.created_at
      FROM m02_tenancy.tenants t WHERE t.id = target;
END
$$""",
    # A66 (R21, C61): every workspace, lifecycle only. This is the one definer here with no target
    # at all, so step 2 has nothing to take from a row -- which is exactly why the five columns it
    # answers are the whole of the boundary: an operator sees that a workspace exists, what it is
    # called and what state it is in, and reads none of its data.
    """CREATE FUNCTION m02_tenancy.list_workspaces_for_operator(p_after text, p_limit integer,
                                                       p_state text)
RETURNS TABLE (id uuid, name text, kind text, state text, created_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  cursor_id uuid;
BEGIN
  IF oaf.current_credential_kind() IS DISTINCT FROM 'session'
     OR NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'list_workspaces_for_operator: an operator session is required'
      USING ERRCODE = '42501';
  END IF;
  IF p_after IS NOT NULL THEN
    BEGIN
      cursor_id := p_after::uuid;
    EXCEPTION WHEN invalid_text_representation THEN
      RAISE EXCEPTION 'request.bad_cursor' USING ERRCODE = 'P0001';
    END;
  END IF;
  IF p_state IS NOT NULL AND p_state NOT IN ('active', 'suspended', 'deleted') THEN
    RAISE EXCEPTION 'tenant.invalid_state' USING ERRCODE = 'P0001';
  END IF;
  RETURN QUERY
    SELECT t.id, t.name, t.kind, t.state, t.created_at
      FROM m02_tenancy.tenants t
     WHERE (cursor_id IS NULL OR t.id > cursor_id)
       AND (p_state IS NULL OR t.state = p_state)
     ORDER BY t.id
     LIMIT LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200);
END
$$""",
    # A78 (R38): the tenant and the type of one event, for a consumer that holds no grant on this
    # module's outbox and must not read a payload. Owned by this module's reader role rather than
    # by the tenancy role, so the maintenance call gets these two fields and no path to the
    # lifecycle tables the tenancy role can write.
    """CREATE FUNCTION m02_tenancy.tenant_lifecycle_event(p_event uuid)
RETURNS TABLE (tenant_id uuid, event_type text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_event IS NULL THEN
    RAISE EXCEPTION 'tenant_lifecycle_event: invalid argument' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY
    SELECT o.tenant_id, o.type FROM m02_tenancy.outbox o WHERE o.id = p_event;
END
$$""",
    # A76 (R10, R33, R38): this module's events after a cursor, in the shape M3 already ships, so a
    # consumer reads one shape across modules. No payload leaves here.
    """CREATE FUNCTION m02_tenancy.read_outbox(p_after bigint, p_limit integer)
RETURNS TABLE (seq bigint, event_id uuid, event_type text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN QUERY
    SELECT o.seq, o.id, o.type
      FROM m02_tenancy.outbox o
     WHERE o.seq > COALESCE(p_after, 0)
     ORDER BY o.seq
     LIMIT LEAST(GREATEST(COALESCE(p_limit, 100), 1), 1000);
END
$$""",
    # A77 (R33, R38): one job for this consumer and event; the tenant comes from this module's own
    # event row and never from the consumer, so a consumer cannot queue work against a tenant it
    # has no event for.
    """CREATE FUNCTION m02_tenancy.enqueue_event_job(p_event uuid, p_consumer text) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  event_tenant uuid;
BEGIN
  SELECT o.tenant_id INTO event_tenant FROM m02_tenancy.outbox o WHERE o.id = p_event;
  IF event_tenant IS NULL THEN
    RAISE EXCEPTION 'enqueue_event_job: no such event' USING ERRCODE = 'P0002';
  END IF;
  RETURN oaf.enqueue_event_job_row(event_tenant, p_consumer, p_event);
END
$$""",
)

SIGNATURES = (
    f"{SCHEMA}.create_personal_tenant(text, text, uuid, text)",
    f"{SCHEMA}.create_buyer_tenant(text, text)",
    f"{SCHEMA}.list_buyer_tenants(text, integer, text)",
    f"{SCHEMA}.get_buyer_tenant(uuid)",
    f"{SCHEMA}.set_buyer_suspended(uuid, boolean, text)",
    f"{SCHEMA}.set_workspace_suspended_as_operator(uuid, boolean, text)",
    f"{SCHEMA}.set_workspace_publisher_status(uuid, boolean)",
    f"{SCHEMA}.list_workspaces_for_operator(text, integer, text)",
    f"{SCHEMA}.tenant_lifecycle_event(uuid)",
    f"{SCHEMA}.read_outbox(bigint, integer)",
    f"{SCHEMA}.enqueue_event_job(uuid, text)",
)

# What A56-A66's owner needs, table by table, and nothing else. Measured on a migrated database
# before this migration: oaf_tenancy held USAGE on the oaf schema and EXECUTE on the five authority
# functions its bodies call, and **no privilege on any table and no USAGE on this schema at all**.
# M02 section 2 says its per-table grants are "in M01 section 1", but M1's migrations run before
# this schema's tables exist, so there was nothing for them to grant.
TENANCY_GRANTS = (
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO oaf_tenancy",
    # Reads the row it is about to change, writes the create and the lifecycle change. No DELETE:
    # a tenants row is removed only by the grace-end purge, whose definers are oaf-api#124's.
    #
    # UPDATE is granted column by column, as M3's lifecycle owner's is: these bodies change a
    # workspace's lifecycle and its publisher flag, and nothing here may rewrite a tenant's name,
    # its parent, its language or its created_at. Table-wide UPDATE would have let the one role
    # that bypasses the tenant wall rewrite every column of every tenant's row.
    f"GRANT SELECT, INSERT ON {SCHEMA}.tenants TO oaf_tenancy",
    f"GRANT UPDATE (state, suspended_at, suspended_by, is_publisher) ON {SCHEMA}.tenants "
    "TO oaf_tenancy",
    # Rule 10: the event goes in the transaction of the change, so the definer writes it and
    # nothing here reads the outbox back.
    f"GRANT INSERT ON {SCHEMA}.outbox TO oaf_tenancy",
    # The authority copy these definers keep in step (R21 step 4), and the verified row step 1
    # reads the parent link and the lifecycle state from. Column-level UPDATE for the same reason:
    # parent_id is written once, by the insert that creates the row, and no body here may move a
    # tenant to a different parent afterwards.
    "GRANT SELECT, INSERT ON oaf.tenant_links TO oaf_tenancy",
    "GRANT UPDATE (state, suspended_by, is_publisher) ON oaf.tenant_links TO oaf_tenancy",
    # The verified row of R21 step 3. SELECT as well as INSERT because INSERT ... RETURNING id
    # reads the column it returns.
    "GRANT SELECT, INSERT ON oaf.lifecycle_ops TO oaf_tenancy",
)

READER_GRANTS = (
    # A78's and A76's owner: one table, four columns, read only, and no login. Its two bodies are
    # the only way anything reaches this privilege.
    #
    # The columns are named rather than granted table-wide, and the one left out is `payload`.
    # "No payload leaves here" is the claim both bodies make, and granting SELECT on the whole
    # table would leave that claim resting only on what the two bodies happen to select today.
    f"GRANT USAGE ON SCHEMA {SCHEMA} TO {READER}",
    f"GRANT SELECT (seq, id, tenant_id, type) ON {SCHEMA}.outbox TO {READER}",
    # A77's owner reads the event's tenant and calls A92, which M1 already grants it EXECUTE on.
    # It also needs USAGE on the authority schema to reach that function at all: M1's own grant of
    # that USAGE names its event-job owner and not this one, because this module's roles did not
    # exist to be named when M1's migration was written. Without it A77 fails at its last line
    # with "permission denied for schema oaf", which is where the suite found it.
    f"GRANT USAGE ON SCHEMA {SCHEMA}, oaf TO {EVENT_JOBS}",
    # Two columns: A77 reads an event's tenant, keyed on the event's id, and nothing else.
    f"GRANT SELECT (id, tenant_id) ON {SCHEMA}.outbox TO {EVENT_JOBS}",
)

EXECUTE_GRANTS = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    # Sign-up runs as oaf_auth and the first admin as oaf_app; which of the two it is decides the
    # lifecycle row's "by", inside the body.
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.create_personal_tenant(text, text, uuid, text) "
    "TO oaf_auth, oaf_app",
    *(
        f"GRANT EXECUTE ON FUNCTION {SCHEMA}.{name} TO oaf_app"
        for name in (
            "create_buyer_tenant(text, text)",
            "list_buyer_tenants(text, integer, text)",
            "get_buyer_tenant(uuid)",
            "set_buyer_suspended(uuid, boolean, text)",
            "set_workspace_suspended_as_operator(uuid, boolean, text)",
            "set_workspace_publisher_status(uuid, boolean)",
            "list_workspaces_for_operator(text, integer, text)",
        )
    ),
    # A78: the maintenance role; the on_tenant_lifecycle owners join in their own phase.
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.tenant_lifecycle_event(uuid) TO oaf_maint",
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.read_outbox(bigint, integer) TO oaf_app, oaf_worker",
    f"GRANT EXECUTE ON FUNCTION {SCHEMA}.enqueue_event_job(uuid, text) TO oaf_app, oaf_worker",
)

# The momentary grant (oaf-api#21): oaf_owner holds ADMIN OPTION on each owner role, takes SET for
# the ownership change alone and gives it back, with CREATE on the schema for the same moment.
# Postgres 16 lets a non-superuser hand an object only to a role it can SET ROLE to.
OWNERS = (
    f"GRANT oaf_tenancy, {READER}, {EVENT_JOBS} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_tenancy, {READER}, {EVENT_JOBS}",
    *(
        f"ALTER FUNCTION {SCHEMA}.{name} OWNER TO oaf_tenancy"
        for name in (
            "create_personal_tenant(text, text, uuid, text)",
            "create_buyer_tenant(text, text)",
            "list_buyer_tenants(text, integer, text)",
            "get_buyer_tenant(uuid)",
            "set_buyer_suspended(uuid, boolean, text)",
            "set_workspace_suspended_as_operator(uuid, boolean, text)",
            "set_workspace_publisher_status(uuid, boolean)",
            "list_workspaces_for_operator(text, integer, text)",
        )
    ),
    f"ALTER FUNCTION {SCHEMA}.tenant_lifecycle_event(uuid) OWNER TO {READER}",
    f"ALTER FUNCTION {SCHEMA}.read_outbox(bigint, integer) OWNER TO {READER}",
    f"ALTER FUNCTION {SCHEMA}.enqueue_event_job(uuid, text) OWNER TO {EVENT_JOBS}",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_tenancy, {READER}, {EVENT_JOBS}",
    f"REVOKE oaf_tenancy, {READER}, {EVENT_JOBS} FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*DEFINERS, *TENANCY_GRANTS, *READER_GRANTS, *EXECUTE_GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
