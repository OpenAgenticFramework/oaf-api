# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The authority schema: M01 section 1's ``oaf`` tables and the round-0 definers.

Runs as ``oaf_owner``, which owns every table here. No application role is granted anything on a
table; they reach this schema only through the definers below (ADR 0014). Each definer is written
out in full in one string so the coverage guard can read its expected body from this file.
"""

from alembic import op

revision = "0001_roles_and_authority"
down_revision = None
branch_labels = None
depends_on = None

TABLES = (
    """
    CREATE TABLE oaf.credentials (
        hash text PRIMARY KEY CHECK (hash ~ '^[0-9a-f]{64}$'),
        credential_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        kind text NOT NULL CHECK (kind IN ('session', 'api_key', 'run', 'delegation', 'job',
                                           'approval_link', 'file_link')),
        acting_tenant_id uuid,
        revoked boolean NOT NULL DEFAULT false,
        expires_at timestamptz,
        auth_time timestamptz,
        auth_method text,
        subject_id uuid,
        pending_action_id uuid,
        bound_runner_id text,
        file_id uuid,
        method text,
        issuer_credential_id uuid,
        issuer_kind text,
        issuer_subject_id uuid,
        bound_source_kind text,
        bound_source_id uuid,
        bound_scope jsonb,
        created_at timestamptz NOT NULL DEFAULT now(),
        CHECK (acting_tenant_id IS NULL OR kind = 'delegation'),
        CHECK (pending_action_id IS NULL OR kind = 'approval_link'),
        CHECK (bound_runner_id IS NULL OR kind = 'run'),
        CHECK ((file_id IS NULL AND method IS NULL) OR kind = 'file_link'),
        -- An API key always expires, and never more than one year after it was minted.
        CHECK (kind <> 'api_key'
               OR (expires_at IS NOT NULL AND expires_at <= created_at + interval '1 year'))
    )
    """,
    "CREATE INDEX credentials_tenant_idx ON oaf.credentials (tenant_id)",
    # Two concurrent redemptions of one upload link cannot both mint (Ruling (2026-10-29) T9).
    """
    CREATE UNIQUE INDEX credentials_one_put_per_link ON oaf.credentials (bound_source_id)
        WHERE kind = 'file_link' AND method = 'PUT'
    """,
    """
    CREATE TABLE oaf.credential_grants (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        credential_hash text NOT NULL REFERENCES oaf.credentials (hash) ON DELETE CASCADE,
        installation_id uuid,
        support_grant_id uuid,
        CHECK ((installation_id IS NULL) <> (support_grant_id IS NULL)),
        UNIQUE (credential_hash, installation_id),
        UNIQUE (credential_hash, support_grant_id)
    )
    """,
    """
    CREATE TABLE oaf.memberships (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        user_id uuid NOT NULL,
        tenant_id uuid NOT NULL,
        role text NOT NULL CHECK (role IN ('viewer', 'operator', 'builder', 'admin', 'owner')),
        UNIQUE (user_id, tenant_id)
    )
    """,
    "CREATE INDEX memberships_tenant_idx ON oaf.memberships (tenant_id)",
    """
    CREATE TABLE oaf.installations (
        installation_id uuid PRIMARY KEY,
        tenant_id uuid NOT NULL,
        publisher_tenant_id uuid NOT NULL,
        CHECK (tenant_id <> publisher_tenant_id)
    )
    """,
    "CREATE INDEX installations_publisher_idx ON oaf.installations (publisher_tenant_id)",
    """
    CREATE TABLE oaf.jobs (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        kind text NOT NULL,
        state text NOT NULL DEFAULT 'queued'
            CHECK (state IN ('queued', 'taken', 'done', 'cancelled')),
        consumer text,
        event_id uuid,
        lifecycle_id uuid,
        attempts integer NOT NULL DEFAULT 0,
        lease_until timestamptz,
        taken_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (consumer, event_id)
    )
    """,
    "CREATE INDEX jobs_queued_idx ON oaf.jobs (created_at, id) WHERE state = 'queued'",
    """
    CREATE TABLE oaf.service_identities (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        service text NOT NULL,
        token_hash text NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
        created_at timestamptz NOT NULL DEFAULT now(),
        expires_at timestamptz
    )
    """,
    """
    CREATE TABLE oaf.tenant_links (
        tenant_id uuid PRIMARY KEY,
        parent_id uuid,
        state text NOT NULL CHECK (state IN ('active', 'suspended', 'deleted')),
        suspended_by text,
        is_publisher boolean NOT NULL DEFAULT false,
        deleted_at timestamptz,
        purge_after timestamptz,
        CHECK (parent_id IS NULL OR parent_id <> tenant_id)
    )
    """,
    "CREATE INDEX tenant_links_parent_idx ON oaf.tenant_links (parent_id)",
    """
    CREATE TABLE oaf.support_grant_links (
        grant_id uuid PRIMARY KEY,
        buyer_id uuid NOT NULL,
        publisher_id uuid NOT NULL,
        state text NOT NULL,
        expires_at timestamptz
    )
    """,
    """
    CREATE TABLE oaf.lifecycle_ops (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        target_tenant_id uuid NOT NULL,
        op text NOT NULL CHECK (op IN ('create', 'delete', 'restore')),
        "by" text NOT NULL CHECK ("by" IN ('self', 'publisher', 'operator', 'signup', 'setup')),
        owner_user_id uuid,
        key_state text CHECK (key_state IN ('pending_key', 'key_created')),
        txid xid8 NOT NULL DEFAULT pg_current_xact_id(),
        created_at timestamptz NOT NULL DEFAULT now(),
        CHECK (owner_user_id IS NULL OR (op = 'create' AND "by" IN ('signup', 'setup'))),
        CHECK (key_state IS NULL OR (op = 'create' AND "by" = 'signup'))
    )
    """,
    "CREATE INDEX lifecycle_ops_target_idx ON oaf.lifecycle_ops (target_tenant_id)",
    """
    CREATE TABLE oaf.broker_tokens (
        hash text PRIMARY KEY CHECK (hash ~ '^[0-9a-f]{64}$'),
        tenant_id uuid NOT NULL,
        run_id uuid NOT NULL,
        bound_source text,
        revoked boolean NOT NULL DEFAULT false,
        expires_at timestamptz NOT NULL
    )
    """,
)

# Every definer that inserts a credential hash re-raises a unique violation without the
# original's detail, which would quote the hash (a bearer value at the database layer).
# The credential match every lookup repeats: the hash and the tenant set by scoped_transaction
# must both agree with one live row. Nothing is derived from the tenant setting alone.
DEFINERS = (
    """CREATE FUNCTION oaf.current_tenant() RETURNS uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  found_tenant uuid;
BEGIN
  SELECT c.tenant_id INTO found_tenant
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now());
  RETURN found_tenant;
END
$$""",
    """CREATE FUNCTION oaf.current_installations() RETURNS uuid[]
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  found_ids uuid[];
BEGIN
  SELECT COALESCE(array_agg(g.installation_id ORDER BY g.installation_id)
                  FILTER (WHERE g.installation_id IS NOT NULL), '{}'::uuid[])
    INTO found_ids
    FROM oaf.credentials c
    JOIN oaf.credential_grants g ON g.credential_hash = c.hash
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind = 'delegation';
  RETURN COALESCE(found_ids, '{}'::uuid[]);
END
$$""",
    """CREATE FUNCTION oaf.current_credential_kind() RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  found_kind text;
BEGIN
  SELECT c.kind INTO found_kind
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now());
  RETURN found_kind;
END
$$""",
    """CREATE FUNCTION oaf.current_subject() RETURNS uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  found_subject uuid;
BEGIN
  SELECT c.subject_id INTO found_subject
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now());
  RETURN found_subject;
END
$$""",
    """CREATE FUNCTION oaf.current_credential_id() RETURNS uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  found_id uuid;
BEGIN
  SELECT c.credential_id INTO found_id
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now());
  RETURN found_id;
END
$$""",
    # The authentication step itself: the user id is trusted, the tenant is not.
    """CREATE FUNCTION oaf.mint_session(p_user uuid, p_hash text, p_tenant uuid) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  new_id uuid;
BEGIN
  IF p_user IS NULL OR p_tenant IS NULL OR p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'mint_session: invalid argument' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM oaf.memberships m
                  WHERE m.user_id = p_user AND m.tenant_id = p_tenant) THEN
    RAISE EXCEPTION 'mint_session: not a member of that tenant' USING ERRCODE = '42501';
  END IF;
  BEGIN
    INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, auth_time, expires_at)
    VALUES (p_hash, p_tenant, 'session', p_user, now(), now() + interval '15 minutes')
    RETURNING credential_id INTO new_id;
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'mint_session: that credential already exists' USING ERRCODE = '23505';
  END;
  RETURN new_id;
END
$$""",
    # The tenant is the caller's derived tenant, and only a session may mint a key.
    """CREATE FUNCTION oaf.mint_api_key(p_hash text) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_tenant uuid;
  caller_subject uuid;
  new_id uuid;
BEGIN
  IF p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'mint_api_key: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT c.tenant_id, c.subject_id INTO caller_tenant, caller_subject
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind = 'session';
  IF caller_tenant IS NULL THEN
    RAISE EXCEPTION 'mint_api_key: no live session for the current tenant' USING ERRCODE = '42501';
  END IF;
  BEGIN
    INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at)
    VALUES (p_hash, caller_tenant, 'api_key', caller_subject, now() + interval '90 days')
    RETURNING credential_id INTO new_id;
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'mint_api_key: that credential already exists' USING ERRCODE = '23505';
  END;
  RETURN new_id;
END
$$""",
    """CREATE FUNCTION oaf.enqueue_job() RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_tenant uuid;
  new_job uuid;
BEGIN
  SELECT c.tenant_id INTO caller_tenant
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind IN ('session', 'api_key', 'run');
  IF caller_tenant IS NULL THEN
    RAISE EXCEPTION 'enqueue_job: no full-scope credential for the current tenant'
      USING ERRCODE = '42501';
  END IF;
  INSERT INTO oaf.jobs (tenant_id, kind) VALUES (caller_tenant, 'tenant_job')
  RETURNING id INTO new_job;
  RETURN new_job;
END
$$""",
    # Takes one queued job and mints a job credential in the job's own tenant, valid 15 minutes.
    # Sign-up key jobs are taken only through M3's own dequeue (Ruling (2026-10-29) T15).
    """CREATE FUNCTION oaf.dequeue_job()
RETURNS TABLE (job_id uuid, job_tenant_id uuid, job_kind text, credential text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  taken record;
  bearer text;
BEGIN
  SELECT q.id, q.tenant_id, q.kind INTO taken
    FROM oaf.jobs q
   WHERE q.state = 'queued' AND q.kind <> 'create_tenant_key'
   ORDER BY q.created_at, q.id
   LIMIT 1
   FOR UPDATE SKIP LOCKED;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  UPDATE oaf.jobs SET state = 'taken', taken_at = now(), attempts = attempts + 1
   WHERE id = taken.id;
  bearer := replace(gen_random_uuid()::text, '-', '') || replace(gen_random_uuid()::text, '-', '');
  BEGIN
    INSERT INTO oaf.credentials (hash, tenant_id, kind, expires_at)
    VALUES (encode(sha256(convert_to(bearer, 'UTF8')), 'hex'), taken.tenant_id, 'job',
            now() + interval '15 minutes');
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'dequeue_job: that credential already exists' USING ERRCODE = '23505';
  END;
  job_id := taken.id;
  job_tenant_id := taken.tenant_id;
  job_kind := taken.kind;
  credential := bearer;
  RETURN NEXT;
END
$$""",
    # The buyer comes from the installation row, which must belong to the caller's derived
    # publisher tenant; the publisher is the caller's derived tenant.
    """CREATE FUNCTION oaf.mint_delegation(p_hash text, p_installation uuid) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  publisher uuid;
  buyer uuid;
BEGIN
  IF p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$' OR p_installation IS NULL THEN
    RAISE EXCEPTION 'mint_delegation: invalid argument' USING ERRCODE = '22023';
  END IF;
  SELECT c.tenant_id INTO publisher
    FROM oaf.credentials c
   WHERE c.hash = NULLIF(current_setting('app.credential_hash', true), '')
     AND c.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
     AND NOT c.revoked
     AND (c.expires_at IS NULL OR c.expires_at > now())
     AND c.kind IN ('session', 'api_key');
  IF publisher IS NULL THEN
    RAISE EXCEPTION 'mint_delegation: no publisher credential' USING ERRCODE = '42501';
  END IF;
  SELECT i.tenant_id INTO buyer
    FROM oaf.installations i
   WHERE i.installation_id = p_installation AND i.publisher_tenant_id = publisher;
  IF buyer IS NULL THEN
    RAISE EXCEPTION 'mint_delegation: not an installation of this publisher'
      USING ERRCODE = '42501';
  END IF;
  BEGIN
    INSERT INTO oaf.credentials (hash, tenant_id, kind, acting_tenant_id, expires_at)
    VALUES (p_hash, buyer, 'delegation', publisher, now() + interval '1 hour');
    INSERT INTO oaf.credential_grants (credential_hash, installation_id)
    VALUES (p_hash, p_installation);
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'mint_delegation: that credential already exists' USING ERRCODE = '23505';
  END;
  RETURN buyer;
END
$$""",
    # Aggregates only, for the derived tenant's children, to a session or API key.
    """CREATE FUNCTION oaf.buyer_health() RETURNS TABLE (buyer_tenant_id uuid, buyer_state text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  caller_tenant uuid;
BEGIN
  caller_tenant := oaf.current_tenant();
  IF caller_tenant IS NULL
     OR NOT COALESCE(oaf.current_credential_kind() IN ('session', 'api_key'), false) THEN
    RETURN;
  END IF;
  RETURN QUERY
    SELECT l.tenant_id, l.state
      FROM oaf.tenant_links l
     WHERE l.parent_id = caller_tenant AND l.state <> 'deleted'
     ORDER BY l.tenant_id;
END
$$""",
    # ADR 0020 point 3: the calling service's name for a known token, NULL otherwise.
    """CREATE FUNCTION oaf.verify_service_token(p_token text) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  found_service text;
BEGIN
  IF p_token IS NULL THEN
    RETURN NULL;
  END IF;
  SELECT s.service INTO found_service
    FROM oaf.service_identities s
   WHERE s.token_hash = encode(sha256(convert_to(p_token, 'UTF8')), 'hex')
     AND (s.expires_at IS NULL OR s.expires_at > now());
  RETURN found_service;
END
$$""",
)

GRANTS = (
    # Nothing reaches this schema by default: not the tables, not a new function.
    "REVOKE ALL ON SCHEMA oaf FROM PUBLIC",
    "ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC",
    "REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA oaf FROM PUBLIC",
    "GRANT USAGE ON SCHEMA oaf TO oaf_app, oaf_worker, oaf_auth, oaf_fleet, oaf_minting",
    "GRANT EXECUTE ON FUNCTION oaf.current_tenant() TO oaf_app, oaf_worker, oaf_auth, oaf_fleet",
    "GRANT EXECUTE ON FUNCTION oaf.current_installations() TO oaf_app, oaf_worker, oaf_auth",
    "GRANT EXECUTE ON FUNCTION oaf.current_credential_kind() "
    "TO oaf_app, oaf_worker, oaf_auth, oaf_fleet",
    "GRANT EXECUTE ON FUNCTION oaf.current_subject() TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.current_credential_id() TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.mint_session(uuid, text, uuid) TO oaf_auth",
    "GRANT EXECUTE ON FUNCTION oaf.mint_api_key(text) TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.enqueue_job() TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.dequeue_job() TO oaf_worker",
    "GRANT EXECUTE ON FUNCTION oaf.mint_delegation(text, uuid) TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.buyer_health() TO oaf_app",
    "GRANT EXECUTE ON FUNCTION oaf.verify_service_token(text) TO oaf_app, oaf_worker, oaf_auth",
    # The minting role: what minting, enqueue and dequeue need, and nothing to update or delete
    # a credential with.
    "GRANT SELECT, INSERT ON oaf.credentials TO oaf_minting",
    "GRANT INSERT ON oaf.credential_grants TO oaf_minting",
    "GRANT SELECT ON oaf.memberships, oaf.installations TO oaf_minting",
    "GRANT SELECT, INSERT ON oaf.jobs TO oaf_minting",
    "GRANT UPDATE (state, taken_at, attempts) ON oaf.jobs TO oaf_minting",
    # The fleet role reads the parent links it aggregates over, and nothing else.
    "GRANT SELECT ON oaf.tenant_links TO oaf_fleet",
)

# Hand each definer to its owner role. Postgres 16 lets oaf_owner do that only while it can
# SET ROLE to the new owner, and only while that role has CREATE on the schema. Both are granted
# for this step alone and taken back at once: oaf_owner keeps no membership of an owner role, only
# the ADMIN OPTION bootstrap gave it, which lets it make this grant.
OWNERS = (
    "GRANT oaf_minting, oaf_fleet TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    "GRANT CREATE ON SCHEMA oaf TO oaf_minting, oaf_fleet",
    "ALTER FUNCTION oaf.mint_session(uuid, text, uuid) OWNER TO oaf_minting",
    "ALTER FUNCTION oaf.mint_api_key(text) OWNER TO oaf_minting",
    "ALTER FUNCTION oaf.enqueue_job() OWNER TO oaf_minting",
    "ALTER FUNCTION oaf.dequeue_job() OWNER TO oaf_minting",
    "ALTER FUNCTION oaf.mint_delegation(text, uuid) OWNER TO oaf_minting",
    "ALTER FUNCTION oaf.buyer_health() OWNER TO oaf_fleet",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_minting, oaf_fleet",
    "REVOKE oaf_minting, oaf_fleet FROM oaf_owner",
)


def upgrade() -> None:
    for statement in (*TABLES, *DEFINERS, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
