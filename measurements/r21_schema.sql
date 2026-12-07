-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2026 AInvirion - Xpertians

-- Stand-ins for the R21 measurement (measurements/r21_tenancy.py). Not shipped, never migrated:
-- the script applies this file to a scratch database after the real bootstrap and the real `oaf`
-- baseline, then drops the database. Nothing here is product code; Task 19 writes the real M2.
--
-- Applied in one transaction by the cluster administrator. Objects are created as oaf_owner (the
-- migrate step's identity) through SET ROLE, and each definer is then handed to its owner role
-- with the momentary-grant pattern of oaf/0001 (grant SET on the owner role, change the owner,
-- revoke).
--
-- Lines between "-- r21:<name>" and "-- r21:end" are what the script's negative controls replace
-- (--control no-kind-check, target-from-arg, grant-clause-true). Keep the markers on lines of
-- their own.

SET ROLE oaf_owner;

-- The guard learns that this scratch "migration" has run from its own version table.
CREATE SCHEMA r21_scratch;
CREATE TABLE r21_scratch.alembic_version (version_num varchar(32) PRIMARY KEY);
INSERT INTO r21_scratch.alembic_version (version_num) VALUES ('r21_schema');

-- ---------------------------------------------------------------------- the grant clause's helper

-- The grant-scoped clause's helper (the support-grant twin of oaf.current_installations()): the
-- live delegation's support grants that are approved, unexpired, for this buyer and from the
-- delegation's own publisher. Owned by oaf_owner, like the other current_* helpers.
CREATE FUNCTION oaf.current_support_grants() RETURNS uuid[]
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
$$;

-- ------------------------------------------------------------------------------- tenant tables

CREATE SCHEMA m02_tenancy;
CREATE TABLE m02_tenancy.tenants (
    tenant_id uuid PRIMARY KEY,
    parent_id uuid,
    name text NOT NULL,
    language text NOT NULL,
    state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'suspended', 'deleted')),
    suspended_by text
);
ALTER TABLE m02_tenancy.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE m02_tenancy.tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_wall ON m02_tenancy.tenants
    USING (tenant_id = (SELECT oaf.current_tenant()))
    WITH CHECK (tenant_id = (SELECT oaf.current_tenant()));

-- The buyer's own definitions (M06 / M08 in the product): no installation_id. Full-scope kinds
-- see their tenant's rows; a delegation sees them only through the grant-scoped clause, which
-- holds while the delegation's support grant is approved and unexpired.
CREATE SCHEMA m06_agents;
CREATE TABLE m06_agents.definitions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    name text NOT NULL
);
CREATE INDEX definitions_tenant_idx ON m06_agents.definitions (tenant_id);
ALTER TABLE m06_agents.definitions ENABLE ROW LEVEL SECURITY;
ALTER TABLE m06_agents.definitions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_wall ON m06_agents.definitions
    USING (tenant_id = (SELECT oaf.current_tenant())
           AND ((SELECT oaf.current_credential_kind()) IN ('session', 'api_key', 'run')
-- r21:grant-clause
                OR cardinality((SELECT oaf.current_support_grants())) > 0
-- r21:end
           ))
    WITH CHECK (tenant_id = (SELECT oaf.current_tenant())
           AND ((SELECT oaf.current_credential_kind()) IN ('session', 'api_key', 'run')
-- r21:grant-clause
                OR cardinality((SELECT oaf.current_support_grants())) > 0
-- r21:end
           ));

-- M3's secrets: full scope only. No delegation of any kind reaches them.
CREATE SCHEMA m03_vault;
CREATE TABLE m03_vault.secrets (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    name text NOT NULL,
    ciphertext bytea NOT NULL
);
ALTER TABLE m03_vault.secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE m03_vault.secrets FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_wall ON m03_vault.secrets
    USING (tenant_id = (SELECT oaf.current_tenant())
           AND (SELECT oaf.current_credential_kind()) IN ('session', 'api_key', 'run'))
    WITH CHECK (tenant_id = (SELECT oaf.current_tenant())
           AND (SELECT oaf.current_credential_kind()) IN ('session', 'api_key', 'run'));

GRANT USAGE ON SCHEMA m02_tenancy, m06_agents, m03_vault TO oaf_app;
GRANT SELECT ON m02_tenancy.tenants, m06_agents.definitions, m03_vault.secrets TO oaf_app;

-- -------------------------------------------------------------------------------- M2 definers

-- A publisher creates a buyer. The new tenant id is generated here; the parent is the caller's
-- derived tenant, which must be an active publisher that is not itself a buyer.
CREATE FUNCTION m02_tenancy.create_buyer_tenant(p_name text, p_language text)
RETURNS TABLE (new_tenant_id uuid, new_lifecycle_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  child uuid;
  op_id uuid;
BEGIN
  IF p_name IS NULL OR p_language IS NULL THEN
    RAISE EXCEPTION 'create_buyer_tenant: invalid argument' USING ERRCODE = '22023';
  END IF;
  caller := oaf.current_tenant();
  IF caller IS NULL THEN
    RAISE EXCEPTION 'create_buyer_tenant: no live credential' USING ERRCODE = '42501';
  END IF;
-- r21:kind-check
  IF NOT COALESCE(oaf.current_credential_kind() IN ('session', 'api_key'), false) THEN
    RAISE EXCEPTION 'create_buyer_tenant: credential kind not admitted' USING ERRCODE = '42501';
  END IF;
-- r21:end
  IF NOT EXISTS (SELECT 1 FROM oaf.tenant_links l
                  WHERE l.tenant_id = caller AND l.is_publisher AND l.parent_id IS NULL
                    AND l.state = 'active') THEN
    RAISE EXCEPTION 'create_buyer_tenant: not an active publisher' USING ERRCODE = '42501';
  END IF;
  child := gen_random_uuid();
  INSERT INTO m02_tenancy.tenants (tenant_id, parent_id, name, language)
  VALUES (child, caller, p_name, p_language);
  INSERT INTO oaf.tenant_links (tenant_id, parent_id, state) VALUES (child, caller, 'active');
  INSERT INTO oaf.lifecycle_ops (target_tenant_id, op, "by")
  VALUES (child, 'create', 'publisher')
  RETURNING id INTO op_id;
  new_tenant_id := child;
  new_lifecycle_id := op_id;
  RETURN NEXT;
END
$$;

-- A publisher suspends one of its buyers. The argument only selects a row; the target is the
-- verified tenant_links row whose parent is the caller, never the caller itself.
CREATE FUNCTION m02_tenancy.set_buyer_suspended(p_tenant uuid, p_suspended boolean, p_reason text)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller uuid;
  target uuid;
BEGIN
  IF p_tenant IS NULL OR p_suspended IS NULL THEN
    RAISE EXCEPTION 'set_buyer_suspended: invalid argument' USING ERRCODE = '22023';
  END IF;
  caller := oaf.current_tenant();
  IF caller IS NULL THEN
    RAISE EXCEPTION 'set_buyer_suspended: no live credential' USING ERRCODE = '42501';
  END IF;
  IF NOT COALESCE(oaf.current_credential_kind() IN ('session', 'api_key'), false) THEN
    RAISE EXCEPTION 'set_buyer_suspended: credential kind not admitted' USING ERRCODE = '42501';
  END IF;
-- r21:verified-target
  SELECT l.tenant_id INTO target
    FROM oaf.tenant_links l
   WHERE l.tenant_id = p_tenant AND l.parent_id = caller AND l.state <> 'deleted';
  IF target IS NULL OR target = caller THEN
    RAISE EXCEPTION 'set_buyer_suspended: not a buyer of the caller' USING ERRCODE = '42501';
  END IF;
-- r21:end
  UPDATE m02_tenancy.tenants
     SET state = CASE WHEN p_suspended THEN 'suspended' ELSE 'active' END,
         suspended_by = CASE WHEN p_suspended THEN 'publisher' END
   WHERE tenant_id = target;
  UPDATE oaf.tenant_links
     SET state = CASE WHEN p_suspended THEN 'suspended' ELSE 'active' END,
         suspended_by = CASE WHEN p_suspended THEN 'publisher' END
   WHERE tenant_id = target;
  RETURN target;
END
$$;

-- The buyer's one key, minted from create_buyer_tenant's create row of THIS transaction only
-- (R34): a row of an earlier transaction is refused. Returns the bearer once.
CREATE FUNCTION oaf.mint_buyer_api_key(p_lifecycle uuid) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  publisher uuid;
  target uuid;
  bearer text;
BEGIN
  IF p_lifecycle IS NULL THEN
    RAISE EXCEPTION 'mint_buyer_api_key: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT c.tenant_id INTO publisher
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind IN ('session', 'api_key');
  IF publisher IS NULL THEN
    RAISE EXCEPTION 'mint_buyer_api_key: no publisher credential' USING ERRCODE = '42501';
  END IF;
  SELECT o.target_tenant_id INTO target
    FROM oaf.lifecycle_ops o
    JOIN oaf.tenant_links l ON l.tenant_id = o.target_tenant_id
   WHERE o.id = p_lifecycle AND o.op = 'create' AND o."by" = 'publisher'
     AND o.txid = pg_current_xact_id() AND l.parent_id = publisher;
  IF target IS NULL THEN
    RAISE EXCEPTION 'mint_buyer_api_key: not a create row of this transaction'
      USING ERRCODE = '42501';
  END IF;
  bearer := replace(gen_random_uuid()::text, '-', '') || replace(gen_random_uuid()::text, '-', '');
  BEGIN
    INSERT INTO oaf.credentials (hash, tenant_id, kind, expires_at)
    VALUES (encode(sha256(convert_to(bearer, 'UTF8')), 'hex'), target, 'api_key',
            now() + interval '90 days');
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'mint_buyer_api_key: that credential already exists' USING ERRCODE = '23505';
  END;
  RETURN bearer;
END
$$;

-- The support-grant form of mint_delegation (M02 OQ 4): buyer and publisher come from an
-- approved, unexpired support_grant_links row whose publisher is the caller's derived tenant; the
-- delegation lives 15 minutes (the fake's lifetime, M02 OQ 7), capped at the grant's expiry.
CREATE FUNCTION oaf.mint_delegation_for_grant(p_hash text, p_grant uuid) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  publisher uuid;
  buyer uuid;
  grant_end timestamptz;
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
  SELECT s.buyer_id, s.expires_at INTO buyer, grant_end
    FROM oaf.support_grant_links s
   WHERE s.grant_id = p_grant AND s.publisher_id = publisher AND s.buyer_id <> publisher
     AND s.state = 'approved' AND s.expires_at > now();
  IF buyer IS NULL THEN
    RAISE EXCEPTION 'mint_delegation_for_grant: no approved, unexpired grant'
      USING ERRCODE = '42501';
  END IF;
  BEGIN
    INSERT INTO oaf.credentials (hash, tenant_id, kind, acting_tenant_id, expires_at)
    VALUES (p_hash, buyer, 'delegation', publisher,
            LEAST(now() + interval '15 minutes', grant_end));
    INSERT INTO oaf.credential_grants (credential_hash, support_grant_id)
    VALUES (p_hash, p_grant);
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'mint_delegation_for_grant: that credential already exists'
      USING ERRCODE = '23505';
  END;
  RETURN buyer;
END
$$;

-- ------------------------------------------------------------------------------------- grants

REVOKE ALL ON FUNCTION oaf.current_support_grants() FROM PUBLIC;
REVOKE ALL ON FUNCTION m02_tenancy.create_buyer_tenant(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION m02_tenancy.set_buyer_suspended(uuid, boolean, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION oaf.mint_buyer_api_key(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION oaf.mint_delegation_for_grant(text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION oaf.current_support_grants() TO oaf_app;
GRANT EXECUTE ON FUNCTION m02_tenancy.create_buyer_tenant(text, text) TO oaf_app;
GRANT EXECUTE ON FUNCTION m02_tenancy.set_buyer_suspended(uuid, boolean, text) TO oaf_app;
GRANT EXECUTE ON FUNCTION oaf.mint_buyer_api_key(uuid) TO oaf_app;
GRANT EXECUTE ON FUNCTION oaf.mint_delegation_for_grant(text, uuid) TO oaf_app;

-- oaf_tenancy: BYPASSRLS, limited by grants to M2's tenancy tables and the authority rows it
-- keeps; it derives the caller through the oaf helpers, so it needs EXECUTE on them (an addition
-- to those two pins, which the scratch manifest carries).
GRANT USAGE ON SCHEMA oaf, m02_tenancy TO oaf_tenancy;
GRANT SELECT, INSERT, UPDATE ON m02_tenancy.tenants TO oaf_tenancy;
GRANT SELECT, INSERT, UPDATE ON oaf.tenant_links TO oaf_tenancy;
GRANT SELECT, INSERT ON oaf.lifecycle_ops TO oaf_tenancy;
GRANT EXECUTE ON FUNCTION oaf.current_tenant(), oaf.current_credential_kind() TO oaf_tenancy;
-- oaf_crossmint: the buyer key only.
GRANT USAGE ON SCHEMA oaf TO oaf_crossmint;
GRANT SELECT, INSERT ON oaf.credentials TO oaf_crossmint;
GRANT SELECT ON oaf.lifecycle_ops, oaf.tenant_links TO oaf_crossmint;
-- The minting role reads the grant's authority copy.
GRANT SELECT ON oaf.support_grant_links TO oaf_minting;

-- --------------------------------------------------------------------------------- ownership

-- oaf_owner holds ADMIN OPTION on oaf_tenancy, oaf_minting and oaf_crossmint (bootstrap), so it
-- grants itself SET on all three the way oaf/0001 and m02_tenancy/0002_tenancy_definers do.
--
-- oaf_tenancy used to be granted here by the administrator instead, because the roster held no
-- ADMIN OPTION on it at phase 1. It holds one now -- a migration can hand an object only to a role
-- it can SET ROLE to, and m02_tenancy/0002_tenancy_definers hands it eight functions -- so this
-- file no longer has to reach for the administrator. That matters beyond tidiness: the grant and
-- the revoke below ran as the **administrator**, so they rewrote and then removed the roster's own
-- ADMIN OPTION row, and the guard reported it missing. Run as oaf_owner, as a migration does, they
-- touch only oaf_owner's own momentary grant and leave the roster's alone.
SET ROLE oaf_owner;
GRANT oaf_tenancy, oaf_minting, oaf_crossmint TO oaf_owner WITH INHERIT FALSE, SET TRUE;
GRANT CREATE ON SCHEMA m02_tenancy TO oaf_tenancy;
GRANT CREATE ON SCHEMA oaf TO oaf_crossmint, oaf_minting;
ALTER FUNCTION m02_tenancy.create_buyer_tenant(text, text) OWNER TO oaf_tenancy;
ALTER FUNCTION m02_tenancy.set_buyer_suspended(uuid, boolean, text) OWNER TO oaf_tenancy;
ALTER FUNCTION oaf.mint_buyer_api_key(uuid) OWNER TO oaf_crossmint;
ALTER FUNCTION oaf.mint_delegation_for_grant(text, uuid) OWNER TO oaf_minting;
REVOKE CREATE ON SCHEMA m02_tenancy FROM oaf_tenancy;
REVOKE CREATE ON SCHEMA oaf FROM oaf_crossmint, oaf_minting;
REVOKE oaf_tenancy, oaf_minting, oaf_crossmint FROM oaf_owner;
RESET ROLE;
