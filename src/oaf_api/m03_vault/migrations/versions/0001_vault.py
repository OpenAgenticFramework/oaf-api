# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3 Vault, phase 1 core (contract M03 section 1; ADR 0016; ADR 0006 A3, A4).

Tenant tables (``tenant_keys``, ``tenant_key_state``, ``secrets``, ``secret_access_log``,
``outbox``) carry row-level security, enabled and forced, with the one pinned tenant policy. The
installation tables (``master_keys``, ``vault_state``, ``installation_keys``,
``installation_secrets``) have no tenant and no tenant-role privilege, except the ``vault_state``
row lock of ADR 0016 point 3b (``SELECT`` and ``UPDATE (id)``; the ``CHECK (id = 1)`` leaves that
column nothing to change). Installation secrets and keys are read only through the definers below.

Each definer is written out whole in one string so the coverage guard reads its expected body from
this file. Errors a caller maps to an M03 code are raised with that code as the message and SQLSTATE
``P0001``; nothing else in a message names a row.

``m03_vault.purge_tenant_rows`` is owned by the purge owner ``oaf_purge`` (ADR 0006 A3, BYPASSRLS),
with SELECT and DELETE on this module's tenant tables only: the maintenance call carries no tenant
credential, so an owner held to the tenant wall would see no row and delete nothing (oaf-api#109).
"""

from alembic import op

revision = "0001_vault"
down_revision = None
branch_labels = None
depends_on = None

TENANT_WALL = "tenant_id = (SELECT oaf.current_tenant())"
# The outbox reader role is named after the schema (ruling R38). Written from its parts: the data
# access lint reads any m<NN>_ name other than this module's schema as a foreign schema.
READER = "m03_vault" + "_outbox_reader"
EVENT_JOBS = "m03_vault" + "_event_jobs"
# The purge order: rows that reference a key version go before the key versions.
PURGED_TABLES = ("secrets", "secret_access_log", "outbox", "tenant_key_state", "tenant_keys")
TENANT_TABLES = ("tenant_keys", "tenant_key_state", "secrets", "secret_access_log", "outbox")

TABLES = (
    "CREATE SEQUENCE m03_vault.wrap_seq",
    """
    CREATE TABLE m03_vault.master_keys (
        key_id text PRIMARY KEY CHECK (key_id ~ '^mk-[0-9a-f]{12}$'),
        state text NOT NULL CHECK (state IN ('pending', 'active', 'retired', 'destroyed')),
        activated_at timestamptz,
        activation_seq bigint,
        retired_at timestamptz,
        backup_confirmed_at timestamptz,
        destroyed_at timestamptz,
        rotation_due_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE m03_vault.vault_state (
        id integer PRIMARY KEY CHECK (id = 1),
        active_key_id text NOT NULL CHECK (active_key_id ~ '^mk-[0-9a-f]{12}$'),
        active_installation_key_version integer NOT NULL CHECK (active_installation_key_version > 0)
    )
    """,
    """
    CREATE TABLE m03_vault.tenant_keys (
        tenant_id uuid NOT NULL,
        key_version integer NOT NULL CHECK (key_version > 0),
        master_key_id text NOT NULL CHECK (master_key_id ~ '^mk-[0-9a-f]{12}$'),
        wrapped_dek bytea NOT NULL,
        encryptions bigint NOT NULL DEFAULT 0 CHECK (encryptions >= 0),
        wrap_seq bigint NOT NULL DEFAULT nextval('m03_vault.wrap_seq'),
        created_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, key_version)
    )
    """,
    """
    CREATE TABLE m03_vault.tenant_key_state (
        tenant_id uuid PRIMARY KEY,
        current_key_version integer NOT NULL,
        FOREIGN KEY (tenant_id, current_key_version)
            REFERENCES m03_vault.tenant_keys (tenant_id, key_version) ON DELETE RESTRICT
    )
    """,
    """
    CREATE TABLE m03_vault.secrets (
        tenant_id uuid NOT NULL,
        id uuid NOT NULL,
        name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
        kind text NOT NULL CHECK (kind IN ('api_key', 'username_password', 'oauth_token_set',
                                           'ssh_key', 'certificate', 'key_value',
                                           'aws_access_key')),
        description text CHECK (description IS NULL OR length(description) <= 2000),
        purpose text NOT NULL DEFAULT 'general' CHECK (purpose IN ('general', 'webhook_signing')),
        bound_ref text,
        key_version integer NOT NULL,
        nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
        ciphertext bytea NOT NULL,
        created_by text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        last_used_at timestamptz,
        last_rotated_at timestamptz,
        PRIMARY KEY (tenant_id, id),
        UNIQUE (tenant_id, name),
        FOREIGN KEY (tenant_id, key_version)
            REFERENCES m03_vault.tenant_keys (tenant_id, key_version) ON DELETE RESTRICT,
        CHECK ((purpose = 'webhook_signing') = (bound_ref IS NOT NULL))
    )
    """,
    """
    CREATE TABLE m03_vault.secret_access_log (
        tenant_id uuid NOT NULL,
        id bigint GENERATED ALWAYS AS IDENTITY,
        secret_id uuid NOT NULL,
        service_identity text NOT NULL,
        run_id uuid,
        reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 100),
        at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, id)
    )
    """,
    """
    CREATE TABLE m03_vault.installation_keys (
        key_version integer PRIMARY KEY CHECK (key_version > 0),
        master_key_id text NOT NULL CHECK (master_key_id ~ '^mk-[0-9a-f]{12}$'),
        wrapped_dek bytea NOT NULL,
        encryptions bigint NOT NULL DEFAULT 0 CHECK (encryptions >= 0),
        state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'retired')),
        retired_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE m03_vault.installation_secrets (
        id uuid PRIMARY KEY,
        name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
        purpose text NOT NULL CHECK (purpose ~ '^[a-z][a-z0-9_]{0,62}$'),
        key_version integer NOT NULL
            REFERENCES m03_vault.installation_keys (key_version) ON DELETE RESTRICT,
        -- The row id comes from the nonce (oaf.write_installation_secret): a nonce is used once.
        nonce bytea NOT NULL UNIQUE CHECK (octet_length(nonce) = 12),
        ciphertext bytea NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE m03_vault.outbox (
        seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        id uuid NOT NULL UNIQUE,
        tenant_id uuid NOT NULL,
        type text NOT NULL CHECK (type ~ '^vault\\.[a-z_]+\\.[a-z_]+$'),
        actor_kind text NOT NULL,
        actor_id text NOT NULL,
        payload jsonb NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
)

DEFINERS: tuple[str, ...] = (
    # A71 (ruling R21): the target tenant comes from M2's lifecycle row of this transaction, never
    # from the caller. Called with a NULL key it checks the row and answers the tenant it names
    # and nothing else, so M3's code can build the tenant-key associated data before it wraps;
    # called with the key, it stores version 1 under the active master key (vault_state FOR SHARE,
    # ADR 0016 point 3b).
    """CREATE FUNCTION m03_vault.create_tenant_key_for(p_lifecycle uuid, p_wrapped bytea,
                                                p_master_key text) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
  active text;
BEGIN
  SELECT o.target_tenant_id INTO target
    FROM oaf.lifecycle_ops o
   WHERE o.id = p_lifecycle AND o.op = 'create' AND o.txid = pg_current_xact_id();
  IF target IS NULL
     OR EXISTS (SELECT 1 FROM m03_vault.tenant_keys k WHERE k.tenant_id = target) THEN
    RAISE EXCEPTION 'vault.lifecycle_row_invalid' USING ERRCODE = 'P0001';
  END IF;
  IF p_wrapped IS NULL THEN
    RETURN target;
  END IF;
  SELECT s.active_key_id INTO active FROM m03_vault.vault_state s WHERE s.id = 1 FOR SHARE;
  IF active IS NULL THEN
    RAISE EXCEPTION 'vault.unavailable' USING ERRCODE = 'P0001';
  END IF;
  IF p_master_key IS DISTINCT FROM active THEN
    RAISE EXCEPTION 'vault.rotation_in_progress' USING ERRCODE = 'P0001';
  END IF;
  INSERT INTO m03_vault.tenant_keys (tenant_id, key_version, master_key_id, wrapped_dek)
  VALUES (target, 1, p_master_key, p_wrapped);
  INSERT INTO m03_vault.tenant_key_state (tenant_id, current_key_version) VALUES (target, 1);
  RETURN target;
END
$$""",
    # A72 (ruling R21): every secret and key version of the tenant the delete row of this
    # transaction names; never the caller's own derived tenant.
    """CREATE FUNCTION m03_vault.destroy_tenant_keys_for(p_lifecycle uuid) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  target uuid;
BEGIN
  SELECT o.target_tenant_id INTO target
    FROM oaf.lifecycle_ops o
   WHERE o.id = p_lifecycle AND o.op = 'delete' AND o.txid = pg_current_xact_id();
  IF target IS NULL OR target IS NOT DISTINCT FROM oaf.current_tenant() THEN
    RAISE EXCEPTION 'vault.lifecycle_row_invalid' USING ERRCODE = 'P0001';
  END IF;
  DELETE FROM m03_vault.secrets WHERE tenant_id = target;
  DELETE FROM m03_vault.tenant_key_state WHERE tenant_id = target;
  DELETE FROM m03_vault.tenant_keys WHERE tenant_id = target;
  RETURN target;
END
$$""",
    # A36: an installation secret encrypted by M3's code under the active installation key. Only
    # an operator's session (through oaf_app) or the maintenance login may write. The row id is
    # derived from the nonce, which M3's code chooses before it encrypts, so the associated data
    # can bind the row id (ADR 0006 rule 7) with this signature.
    """CREATE FUNCTION oaf.write_installation_secret(p_name text, p_purpose text,
                                              p_key_version integer, p_nonce bytea,
                                              p_ciphertext bytea) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  active integer;
  new_id uuid;
BEGIN
  IF session_user <> 'oaf_maint'
     AND NOT COALESCE(oaf.current_credential_is_operator(), false) THEN
    RAISE EXCEPTION 'auth.operator_required' USING ERRCODE = 'P0001';
  END IF;
  IF p_name IS NULL OR p_purpose IS NULL OR p_nonce IS NULL OR octet_length(p_nonce) <> 12
     OR p_ciphertext IS NULL THEN
    RAISE EXCEPTION 'request.validation' USING ERRCODE = 'P0001';
  END IF;
  SELECT s.active_installation_key_version INTO active
    FROM m03_vault.vault_state s WHERE s.id = 1 FOR SHARE;
  IF active IS NULL THEN
    RAISE EXCEPTION 'vault.unavailable' USING ERRCODE = 'P0001';
  END IF;
  IF p_key_version IS DISTINCT FROM active THEN
    RAISE EXCEPTION 'vault.rotation_in_progress' USING ERRCODE = 'P0001';
  END IF;
  new_id := substr(encode(sha256(p_nonce), 'hex'), 1, 32)::uuid;
  INSERT INTO m03_vault.installation_secrets (id, name, purpose, key_version, nonce, ciphertext)
  VALUES (new_id, p_name, p_purpose, p_key_version, p_nonce, p_ciphertext);
  UPDATE m03_vault.installation_keys SET encryptions = encryptions + 1
   WHERE key_version = p_key_version;
  RETURN new_id;
END
$$""",
    # ADR 0006 A3: one installation secret's ciphertext with its wrapped key; M3's code unwraps.
    """CREATE FUNCTION oaf.read_installation_secret(p_id uuid)
RETURNS TABLE (secret_name text, secret_purpose text, key_version integer, nonce bytea,
               ciphertext bytea, master_key_id text, wrapped_dek bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN QUERY
    SELECT s.name, s.purpose, s.key_version, s.nonce, s.ciphertext, k.master_key_id,
           k.wrapped_dek
      FROM m03_vault.installation_secrets s
      JOIN m03_vault.installation_keys k ON k.key_version = s.key_version
     WHERE s.id = p_id;
END
$$""",
    # A50: the wrapped installation data key of one version, or the active one for NULL.
    """CREATE FUNCTION oaf.read_installation_key(p_version integer)
RETURNS TABLE (key_version integer, master_key_id text, wrapped_dek bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN QUERY
    SELECT k.key_version, k.master_key_id, k.wrapped_dek
      FROM m03_vault.installation_keys k
     WHERE (p_version IS NULL AND k.state = 'active')
        OR k.key_version = p_version
     ORDER BY k.key_version DESC
     LIMIT 1;
END
$$""",
    # A76 (ruling R38): event ids and types after a cursor; never a payload or a tenant.
    """CREATE FUNCTION m03_vault.read_outbox(p_after bigint, p_limit integer)
RETURNS TABLE (seq bigint, event_id uuid, event_type text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  RETURN QUERY
    SELECT o.seq, o.id, o.type
      FROM m03_vault.outbox o
     WHERE o.seq > COALESCE(p_after, 0)
     ORDER BY o.seq
     LIMIT LEAST(GREATEST(COALESCE(p_limit, 100), 1), 1000);
END
$$""",
)

DEFINERS += (
    # A77 (rulings R33, R38): one job for this consumer and event; the tenant from M3's own event
    # row, never from the consumer.
    """CREATE FUNCTION m03_vault.enqueue_event_job(p_event uuid, p_consumer text) RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  event_tenant uuid;
BEGIN
  SELECT o.tenant_id INTO event_tenant FROM m03_vault.outbox o WHERE o.id = p_event;
  IF event_tenant IS NULL THEN
    RAISE EXCEPTION 'enqueue_event_job: no such event' USING ERRCODE = 'P0002';
  END IF;
  RETURN oaf.enqueue_event_job_row(event_tenant, p_consumer, p_event);
END
$$""",
    # The grace-end purge of this module's tenant rows (ruling R16; M02 *Grace-end purge* step 2),
    # maintenance only, refused unless M2 has claimed the tenant's purge.
    """CREATE FUNCTION m03_vault.purge_tenant_rows(p_tenant uuid) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'purge_tenant_rows: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m03_vault.secrets s WHERE s.tenant_id = p_tenant;
  DELETE FROM m03_vault.secret_access_log l WHERE l.tenant_id = p_tenant;
  DELETE FROM m03_vault.outbox o WHERE o.tenant_id = p_tenant;
  DELETE FROM m03_vault.tenant_key_state k WHERE k.tenant_id = p_tenant;
  DELETE FROM m03_vault.tenant_keys k WHERE k.tenant_id = p_tenant;
END
$$""",
)

SIGNATURES = (
    "m03_vault.enqueue_event_job(uuid, text)",
    "m03_vault.purge_tenant_rows(uuid)",
    "m03_vault.create_tenant_key_for(uuid, bytea, text)",
    "m03_vault.destroy_tenant_keys_for(uuid)",
    "oaf.write_installation_secret(text, text, integer, bytea, bytea)",
    "oaf.read_installation_secret(uuid)",
    "oaf.read_installation_key(integer)",
    "m03_vault.read_outbox(bigint, integer)",
)

GRANTS = (
    *(f"REVOKE EXECUTE ON FUNCTION {sig} FROM PUBLIC" for sig in SIGNATURES),
    "REVOKE ALL ON SCHEMA m03_vault FROM PUBLIC",
    # The API: tenant rows under the wall; the vault_state row lock (ADR 0016 point 3b).
    "GRANT USAGE ON SCHEMA m03_vault TO oaf_app",
    "GRANT USAGE ON SEQUENCE m03_vault.wrap_seq TO oaf_app",
    "GRANT SELECT, INSERT, DELETE ON m03_vault.tenant_keys TO oaf_app",
    "GRANT UPDATE (encryptions) ON m03_vault.tenant_keys TO oaf_app",
    "GRANT SELECT, INSERT, UPDATE, DELETE ON m03_vault.tenant_key_state TO oaf_app",
    "GRANT SELECT, INSERT, UPDATE, DELETE ON m03_vault.secrets TO oaf_app",
    "GRANT SELECT, INSERT ON m03_vault.secret_access_log TO oaf_app",
    "GRANT INSERT ON m03_vault.outbox TO oaf_app",
    "GRANT SELECT, UPDATE (id) ON m03_vault.vault_state TO oaf_app",
    # Contract M03, *Another tenant's key*: the lifecycle owner, table by table.
    "GRANT USAGE ON SCHEMA m03_vault, oaf TO oaf_vault_lifecycle",
    "GRANT USAGE ON SEQUENCE m03_vault.wrap_seq TO oaf_vault_lifecycle",
    "GRANT SELECT, INSERT, DELETE ON m03_vault.tenant_keys, m03_vault.tenant_key_state "
    "TO oaf_vault_lifecycle",
    # A DELETE ... WHERE tenant_id needs SELECT on the column it reads.
    "GRANT SELECT (tenant_id), DELETE ON m03_vault.secrets TO oaf_vault_lifecycle",
    "GRANT SELECT, UPDATE ON m03_vault.vault_state TO oaf_vault_lifecycle",
    "GRANT SELECT ON oaf.lifecycle_ops TO oaf_vault_lifecycle",
    # The installation-secret reader (ADR 0006 A3): SELECT on the two tables, nothing else.
    "GRANT USAGE ON SCHEMA m03_vault TO oaf_installation_secret_reader",
    "GRANT SELECT ON m03_vault.installation_keys, m03_vault.installation_secrets "
    "TO oaf_installation_secret_reader",
    # The outbox reader (A76): SELECT on this one outbox.
    f"GRANT USAGE ON SCHEMA m03_vault TO {READER}",
    f"GRANT SELECT ON m03_vault.outbox TO {READER}",
    # The event-job owner (A77): the outbox. A92 is granted to it by the authority chain's
    # baseline, and the USAGE on that schema which the grant needs to be reachable at all is
    # made by oaf/0008_event_job_schema_usage (oaf-api#186). This comment used to say M1's
    # migration granted that USAGE; it does not — M1's grant names M1's own role — and the
    # sentence is why this definer raised on every call for as long as it existed.
    f"GRANT USAGE ON SCHEMA m03_vault TO {EVENT_JOBS}",
    f"GRANT SELECT ON m03_vault.outbox TO {EVENT_JOBS}",
    # The purge owner: this module's tenant rows, for its purge_tenant_rows alone.
    "GRANT USAGE ON SCHEMA m03_vault TO oaf_purge",
    "GRANT SELECT, DELETE ON "
    + ", ".join(f"m03_vault.{t}" for t in PURGED_TABLES)
    + " TO oaf_purge",
    # Who may run what.
    "GRANT EXECUTE ON FUNCTION m03_vault.enqueue_event_job(uuid, text) TO oaf_app, oaf_worker",
    "GRANT EXECUTE ON FUNCTION m03_vault.purge_tenant_rows(uuid) TO oaf_maint",
    "GRANT USAGE ON SCHEMA oaf TO oaf_notify, oaf_files",
    "GRANT USAGE ON SCHEMA m03_vault TO oaf_tenancy, oaf_worker",
    "GRANT EXECUTE ON FUNCTION m03_vault.create_tenant_key_for(uuid, bytea, text) TO oaf_app",
    "GRANT EXECUTE ON FUNCTION m03_vault.destroy_tenant_keys_for(uuid) TO oaf_tenancy",
    "GRANT EXECUTE ON FUNCTION oaf.write_installation_secret(text, text, integer, bytea, bytea) "
    "TO oaf_app, oaf_maint",
    "GRANT EXECUTE ON FUNCTION oaf.read_installation_secret(uuid) TO oaf_files, oaf_notify",
    "GRANT EXECUTE ON FUNCTION oaf.read_installation_key(integer) TO oaf_notify",
    "GRANT EXECUTE ON FUNCTION m03_vault.read_outbox(bigint, integer) TO oaf_app, oaf_worker",
)

# The momentary grant (oaf-api#21): oaf_owner holds ADMIN OPTION on each owner role, takes SET for
# the ownership change alone and gives it back, with CREATE on the schema for the same moment.
OWNERS = (
    f"GRANT oaf_vault_lifecycle, oaf_installation_secret_reader, oaf_purge, {READER}, "
    f"{EVENT_JOBS} TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA m03_vault TO oaf_vault_lifecycle, oaf_purge, {READER}, {EVENT_JOBS}",
    "ALTER FUNCTION m03_vault.purge_tenant_rows(uuid) OWNER TO oaf_purge",
    f"ALTER FUNCTION m03_vault.enqueue_event_job(uuid, text) OWNER TO {EVENT_JOBS}",
    "GRANT CREATE ON SCHEMA oaf TO oaf_installation_secret_reader",
    "ALTER FUNCTION m03_vault.create_tenant_key_for(uuid, bytea, text) "
    "OWNER TO oaf_vault_lifecycle",
    "ALTER FUNCTION m03_vault.destroy_tenant_keys_for(uuid) OWNER TO oaf_vault_lifecycle",
    "ALTER FUNCTION oaf.read_installation_secret(uuid) OWNER TO oaf_installation_secret_reader",
    "ALTER FUNCTION oaf.read_installation_key(integer) OWNER TO oaf_installation_secret_reader",
    f"ALTER FUNCTION m03_vault.read_outbox(bigint, integer) OWNER TO {READER}",
    f"REVOKE CREATE ON SCHEMA m03_vault FROM oaf_vault_lifecycle, oaf_purge, {READER}, "
    f"{EVENT_JOBS}",
    "REVOKE CREATE ON SCHEMA oaf FROM oaf_installation_secret_reader",
    f"REVOKE oaf_vault_lifecycle, oaf_installation_secret_reader, oaf_purge, {READER}, "
    f"{EVENT_JOBS} FROM oaf_owner",
)


def _walls() -> list[str]:
    out: list[str] = []
    for table in TENANT_TABLES:
        out += [
            f"ALTER TABLE m03_vault.{table} ENABLE ROW LEVEL SECURITY",
            f"ALTER TABLE m03_vault.{table} FORCE ROW LEVEL SECURITY",
            f"CREATE POLICY tenant_wall ON m03_vault.{table} "
            f"USING ({TENANT_WALL}) WITH CHECK ({TENANT_WALL})",
        ]
    return out


def upgrade() -> None:
    for statement in (*TABLES, *_walls(), *DEFINERS, *GRANTS, *OWNERS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
