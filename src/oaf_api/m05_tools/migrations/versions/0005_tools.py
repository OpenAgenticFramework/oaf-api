# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's phase 3 tables (contract M05 section 1; oaf-api#39, phase 3 Task 1a).

``connections`` shipped with slice 2 (``0001_connections``) and is kept as it is: its wall already
refuses a delegation every write and a ``file_link`` everything, and admits the ``job`` credential,
which section 1 lists it under. This revision adds the rest of section 1 but the two OpenAPI tables,
which are phase 4 (section 8) and arrive with that import.

**Installation tables** -- ``connection_kinds``, ``installation_packages``,
``installation_tool_versions``, ``approved_publishers``, ``trust_roots``, ``revocation_lists`` --
have no ``tenant_id`` and no row-level security (ADR 0006 rule 8). The API login **reads** them
(the catalogue, the trust policy, the connection kinds) and **no application role writes them**:
they are written only through operator-authorised paths, which today means this module's own
migrations (``0007_connection_kinds_seed``) and, from the trust policy's task (oaf-api#41), the
operator's definers. So no tenant credential, whatever the service does, can write installation
scope.

**Tenant tables**, each ``ENABLE`` and ``FORCE`` row-level security with exactly one pinned policy:

* ``oauth_apps`` and ``outbox`` admit the ``job`` credential, as ``connections`` does (section 1,
  the ruling of 2026-10-29 extending ADR 0006 A2): the refresh job reads the app's client id and
  secret handle, and writes ``tools.connection.needs_attention``. Their wall refuses a delegation
  (no section 3 operation admits one to an OAuth app or to an event) and a ``file_link``.
* ``tenant_packages``, ``tenant_tool_versions``, ``mcp_servers``, ``mcp_snapshots`` and
  ``oauth_flows`` refuse the ``job`` credential as well: **no other M05 table admits it**. A
  delegation is refused too. ``pin_tools`` admits one (a publisher pinning tools in its buyer,
  phase 5), and phase 5 adds the ``FOR SELECT`` policy that gives it back the reads, as
  ``connections`` got its own in slice 2: until then the safe side is no reach at all.

**A tool's registered schema version is immutable** (ADR 0002 rule 7; oaf-kernel#167 ruling 8): no
role holds ``UPDATE`` or ``DELETE`` on either tool-version table, and a trigger refuses both from
anyone, the owner included, so a version can be neither rewritten nor deleted and registered
again with another descriptor. The one ``DELETE`` it admits is of a tenant's rows while M2 has
claimed that tenant's purge (ruling R16): a purged tenant has nothing left to pin them. Tools are
**namespaced by publisher**: an extension's tool is named ``<publisher>.…`` (``-`` written
``_``), and only the platform publisher ``oaf`` is exempt, so its
built-ins keep names like ``files.read``. A ``CHECK`` holds that on every row a package registers.
That a tool id is held once -- by one publisher, across installation and tenant scope -- is the
install's refusal (``package.manifest_invalid``), read before the insert; the primary keys here are
the database's half of it inside each table.

**No secret value is stored here** (rules 6): ``client_secret_id``, ``pkce_verifier_id`` and every
other ``*_id`` naming a secret is the handle M3 gave it. **No foreign key leaves this schema**
(rules 4, ``test_module_edges``): an M3 secret, an M18 file or installation object and an M1 team
are plain columns, and the lookup is the owning module's contract call. Foreign keys inside the
schema carry ``tenant_id``, so a child row never points at another tenant's parent.

Grants beyond the reads above are the services' (oaf-api#41 to #44): each task grants the
privileges its operations use, as slice 2 granted ``connections`` no ``UPDATE`` until an operation
needed it.
"""

from alembic import op

revision = "0005_tools"
down_revision = "0004_purge_tenant_rows"
branch_labels = None
depends_on = None

SCHEMA = "m05_tools"

# The walls, written as the manifest's clauses write them; the guard pins the Postgres 16 deparse.
# Admits session, api_key, run and job; refuses a delegation and a file_link.
NO_DELEGATION_NO_LINK = (
    "tenant_id = (SELECT oaf.current_tenant()) "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation' "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
)
# The same, and the job refused as well.
NO_DELEGATION_NO_JOB_NO_LINK = (
    "tenant_id = (SELECT oaf.current_tenant()) "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation' "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'job' "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
)

JOB_TABLES = ("oauth_apps", "outbox")
NO_JOB_TABLES = (
    "tenant_packages",
    "tenant_tool_versions",
    "mcp_servers",
    "mcp_snapshots",
    "oauth_flows",
)
TENANT_TABLES = (*JOB_TABLES, *NO_JOB_TABLES)
INSTALLATION_TABLES = (
    "connection_kinds",
    "installation_packages",
    "installation_tool_versions",
    "approved_publishers",
    "trust_roots",
    "revocation_lists",
)

# Section 4's event types, exactly.
EVENT_TYPES = (
    "tools.connection.created",
    "tools.connection.updated",
    "tools.connection.deleted",
    "tools.connection.tested",
    "tools.connection.needs_attention",
    "tools.tool_version.registered",
    "tools.package.installed",
    "tools.mcp_server.imported",
    "tools.openapi_import.imported",
)

# Spellings shared with the kernel's manifest rules (``oaf_kernel.packages.manifest``): the
# database's half, so a row that reached a table some other way still has a sane shape. The
# service checks the whole rule (full semantic versioning, the descriptor schema).
SLUG = "^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$"
TOOL = "^[a-z][a-z0-9_]*([.][a-z][a-z0-9_]*)+$"
VERSION = "^(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$"
DIGEST = "^sha256:[0-9a-f]{64}$"
KIND = "^[a-z][a-z0-9_]{0,59}$"


def _in(values: tuple[str, ...]) -> str:
    return ", ".join(f"'{v}'" for v in values)


def _namespaced(publisher: str, tool: str) -> str:
    """A package's tool is named under its publisher, ``-`` written ``_``; ``oaf`` is exempt."""
    prefix = f"replace({publisher}, '-', '_') || '.'"
    return f"({publisher} = 'oaf' OR left({tool}, length({publisher}) + 1) = {prefix})"


TABLES: tuple[str, ...] = (
    # ------------------------------------------------------------------ installation scope
    # The shipped catalogue of services a tool reaches; never an LLM provider (rulings R3, R22).
    # ``definition`` is the whole catalogue entry (secret fields, settings, route templates and
    # their exact allowlists); the columns beside it are the ones decisions are taken on.
    f"""
    CREATE TABLE {SCHEMA}.connection_kinds (
        kind text PRIMARY KEY CHECK (kind ~ '{KIND}'),
        auth_method text NOT NULL
            CHECK (auth_method IN ('api_key', 'oauth', 'basic', 'ssh_key', 'aws_key_pair',
                                   'github_app')),
        delivery text NOT NULL CHECK (delivery IN ('brokered', 'minted', 'injected')),
        mintable boolean NOT NULL,
        can_enter_box boolean NOT NULL,
        secret_hosts text[] NOT NULL CHECK (cardinality(secret_hosts) > 0),
        definition jsonb NOT NULL
            CHECK (jsonb_typeof(definition) = 'object' AND definition ->> 'kind' = kind),
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    # Extension packages installed for the whole install; built-in tool packages are rows too
    # (ADR 0002 rule 9). The archive and its signatures are M18 installation objects, named by
    # their handles (ADR 0006 rule 8). One version names one identity forever (ADR 0002 rule 7).
    f"""
    CREATE TABLE {SCHEMA}.installation_packages (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        publisher text NOT NULL CHECK (publisher ~ '{SLUG}'),
        name text NOT NULL CHECK (name ~ '{SLUG}'),
        version text NOT NULL CHECK (version ~ '{VERSION}'),
        identity_digest text NOT NULL CHECK (identity_digest ~ '{DIGEST}'),
        manifest jsonb NOT NULL CHECK (jsonb_typeof(manifest) = 'object'),
        archive_object text NOT NULL CHECK (length(archive_object) BETWEEN 1 AND 200),
        signature_objects text[] NOT NULL CHECK (cardinality(signature_objects) > 0),
        installed_by text NOT NULL CHECK (length(installed_by) BETWEEN 1 AND 80),
        installed_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (publisher, name, version),
        -- What a tool version's (package, publisher) pair refers to, so a row cannot claim a
        -- publisher its package does not have.
        UNIQUE (id, publisher)
    )
    """,
    # One row per (tool, schema version) from built-in or installation packages. ``package_id``
    # is NULL only for slice 2's static catalogue, whose pins carry no package.
    f"""
    CREATE TABLE {SCHEMA}.installation_tool_versions (
        tool_id text NOT NULL CHECK (tool_id ~ '{TOOL}'),
        schema_version integer NOT NULL CHECK (schema_version >= 1),
        package_id uuid,
        publisher text CHECK (publisher ~ '{SLUG}'),
        descriptor jsonb NOT NULL CHECK (jsonb_typeof(descriptor) = 'object'),
        registered_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tool_id, schema_version),
        CHECK ((package_id IS NULL) = (publisher IS NULL)),
        CHECK (publisher IS NULL OR {_namespaced("publisher", "tool_id")}),
        FOREIGN KEY (package_id, publisher)
            REFERENCES {SCHEMA}.installation_packages (id, publisher)
    )
    """,
    # The trust policy (ruling R15): pinned roots (the installation's own automatically, others by
    # the operator, ADR 0018), the publishers approved for each root, and each root's current
    # root-signed revocation list, kept as the envelope's text exactly as the root signed it.
    f"""
    CREATE TABLE {SCHEMA}.trust_roots (
        fingerprint text PRIMARY KEY CHECK (fingerprint ~ '{DIGEST}'),
        name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
        own boolean NOT NULL DEFAULT false,
        pinned_by text NOT NULL CHECK (length(pinned_by) BETWEEN 1 AND 80),
        pinned_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    # The installation's own root is pinned once.
    f"CREATE UNIQUE INDEX trust_roots_one_own ON {SCHEMA}.trust_roots (own) WHERE own",
    # An approval binds a root (oaf-kernel#167 ruling 2): approved for root A is not approved for
    # root B. Unpinning a root takes its approvals and its list with it.
    f"""
    CREATE TABLE {SCHEMA}.approved_publishers (
        publisher text NOT NULL CHECK (publisher ~ '{SLUG}'),
        root_fingerprint text NOT NULL
            REFERENCES {SCHEMA}.trust_roots (fingerprint) ON DELETE CASCADE,
        approved_by text NOT NULL CHECK (length(approved_by) BETWEEN 1 AND 80),
        approved_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (publisher, root_fingerprint)
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.revocation_lists (
        root_fingerprint text PRIMARY KEY
            REFERENCES {SCHEMA}.trust_roots (fingerprint) ON DELETE CASCADE,
        envelope text NOT NULL CHECK (length(envelope) BETWEEN 2 AND 1048576),
        updated_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    # ------------------------------------------------------------------------ tenant scope
    # An extension private to one tenant (ADR 0006 rule 8); the archive and signatures are the
    # tenant's own M18 files. Phase 3 installs installation scope only (P3S-3); the table is here
    # so tenant scope can open later without a schema change.
    f"""
    CREATE TABLE {SCHEMA}.tenant_packages (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        installation_id uuid,
        publisher text NOT NULL CHECK (publisher ~ '{SLUG}'),
        name text NOT NULL CHECK (name ~ '{SLUG}'),
        version text NOT NULL CHECK (version ~ '{VERSION}'),
        identity_digest text NOT NULL CHECK (identity_digest ~ '{DIGEST}'),
        manifest jsonb NOT NULL CHECK (jsonb_typeof(manifest) = 'object'),
        archive_file_id uuid NOT NULL,
        signature_file_ids uuid[] NOT NULL CHECK (cardinality(signature_file_ids) > 0),
        installed_by text NOT NULL CHECK (length(installed_by) BETWEEN 1 AND 80),
        installed_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (tenant_id, publisher, name, version),
        UNIQUE (tenant_id, id),
        UNIQUE (tenant_id, id, publisher)
    )
    """,
    # A registered outside MCP server (section 3): its URL, the connection whose secret the proxy
    # attaches (only for a host in that connection's secret_hosts, R29), and its current snapshot.
    f"""
    CREATE TABLE {SCHEMA}.mcp_servers (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        installation_id uuid,
        name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
        url text NOT NULL CHECK (length(url) BETWEEN 1 AND 2048),
        connection_id uuid,
        status text NOT NULL DEFAULT 'importing' CHECK (status IN ('importing', 'ok', 'failed')),
        current_snapshot_id uuid,
        created_by text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 80),
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (tenant_id, id),
        -- Deleting the connection leaves the server without one (Gap 12's rule for connections).
        FOREIGN KEY (tenant_id, connection_id) REFERENCES {SCHEMA}.connections (tenant_id, id)
            ON DELETE SET NULL (connection_id)
    )
    """,
    # An immutable tools/list snapshot (ADR 0002 rule 10); each produces tool versions.
    f"""
    CREATE TABLE {SCHEMA}.mcp_snapshots (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        mcp_server_id uuid NOT NULL,
        tools jsonb NOT NULL CHECK (jsonb_typeof(tools) = 'array'),
        tool_count integer NOT NULL CHECK (tool_count >= 0),
        taken_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (tenant_id, id),
        FOREIGN KEY (tenant_id, mcp_server_id) REFERENCES {SCHEMA}.mcp_servers (tenant_id, id)
    )
    """,
    # One row per (tool, schema version) from tenant packages and MCP snapshots (and, phase 4,
    # OpenAPI imports). Exactly one source names it.
    f"""
    CREATE TABLE {SCHEMA}.tenant_tool_versions (
        tenant_id uuid NOT NULL,
        tool_id text NOT NULL CHECK (tool_id ~ '{TOOL}'),
        schema_version integer NOT NULL CHECK (schema_version >= 1),
        source text NOT NULL CHECK (source IN ('extension', 'mcp', 'openapi')),
        package_id uuid,
        publisher text CHECK (publisher ~ '{SLUG}'),
        mcp_snapshot_id uuid,
        descriptor jsonb NOT NULL CHECK (jsonb_typeof(descriptor) = 'object'),
        registered_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, tool_id, schema_version),
        CHECK ((source = 'extension') = (package_id IS NOT NULL AND publisher IS NOT NULL)),
        CHECK ((source = 'mcp') = (mcp_snapshot_id IS NOT NULL)),
        CHECK (publisher IS NULL OR {_namespaced("publisher", "tool_id")}),
        FOREIGN KEY (tenant_id, package_id, publisher)
            REFERENCES {SCHEMA}.tenant_packages (tenant_id, id, publisher),
        FOREIGN KEY (tenant_id, mcp_snapshot_id) REFERENCES {SCHEMA}.mcp_snapshots (tenant_id, id)
    )
    """,
    # A tenant's own OAuth client (phase 3: the tenant's app only, P3S-2; phase 5 the per-buyer
    # app, with installation_id). The client secret is an M3 handle.
    f"""
    CREATE TABLE {SCHEMA}.oauth_apps (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        installation_id uuid,
        provider text NOT NULL CHECK (provider ~ '{KIND}'),
        client_id text NOT NULL CHECK (length(client_id) BETWEEN 1 AND 512),
        client_secret_id uuid NOT NULL,
        created_by text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 80),
        created_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (tenant_id, id)
    )
    """,
    # An in-flight OAuth consent (R28): found by the hash of its state value, never the value;
    # single use. ``consumed_xact`` is the transaction that consumed it, which is what
    # ``oaf.oauth_flow_binding`` reads to refuse a flow not consumed in the caller's transaction.
    f"""
    CREATE TABLE {SCHEMA}.oauth_flows (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        state_hash text NOT NULL UNIQUE CHECK (state_hash ~ '^[0-9a-f]{{64}}$'),
        connection_id uuid NOT NULL,
        oauth_app_id uuid NOT NULL,
        pkce_verifier_id uuid NOT NULL,
        token_endpoint text NOT NULL
            CHECK (token_endpoint ~ '^https://' AND length(token_endpoint) <= 2048),
        redirect_after text NOT NULL CHECK (length(redirect_after) BETWEEN 1 AND 2048),
        started_by text NOT NULL CHECK (length(started_by) BETWEEN 1 AND 80),
        created_at timestamptz NOT NULL DEFAULT now(),
        expires_at timestamptz NOT NULL,
        consumed_at timestamptz,
        consumed_xact xid8,
        CHECK ((consumed_at IS NULL) = (consumed_xact IS NULL)),
        -- A flow lives 10 minutes at most (R28); A39 reads it against clock_timestamp().
        CHECK (expires_at > created_at AND expires_at <= created_at + interval '10 minutes'),
        UNIQUE (tenant_id, id),
        FOREIGN KEY (tenant_id, connection_id) REFERENCES {SCHEMA}.connections (tenant_id, id)
            ON DELETE CASCADE,
        FOREIGN KEY (tenant_id, oauth_app_id) REFERENCES {SCHEMA}.oauth_apps (tenant_id, id)
            ON DELETE CASCADE
    )
    """,
    # This module's events (ruling R10), commit-safe as M18's are: ``xact`` is stamped by a
    # trigger and read_outbox returns whole finished transactions only (list A, A76).
    f"""
    CREATE TABLE {SCHEMA}.outbox (
        seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
        tenant_id uuid NOT NULL,
        type text NOT NULL CHECK (type IN ({_in(EVENT_TYPES)})),
        actor_kind text NOT NULL,
        actor_id text NOT NULL,
        payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
        created_at timestamptz NOT NULL DEFAULT now(),
        xact xid8 NOT NULL DEFAULT pg_current_xact_id()
    )
    """,
    f"CREATE INDEX outbox_xact_seq_idx ON {SCHEMA}.outbox (xact, seq)",
    # The due-refresh scan (A82) across every tenant.
    f"CREATE INDEX connections_by_token_expiry ON {SCHEMA}.connections (oauth_token_expires_at) "
    "WHERE oauth_token_expires_at IS NOT NULL",
)

# Trigger functions, not definers: each runs as whoever writes the row.
TRIGGERS: tuple[str, ...] = (
    # As M18's 0003: the inserting transaction's id whatever the writer supplied, never changed.
    """CREATE FUNCTION m05_tools.outbox_stamp_xact() RETURNS trigger
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF NEW.xact IS DISTINCT FROM OLD.xact THEN
      RAISE EXCEPTION 'outbox: xact cannot change' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  NEW.xact := pg_current_xact_id();
  RETURN NEW;
END
$$""",
    f"REVOKE EXECUTE ON FUNCTION {SCHEMA}.outbox_stamp_xact() FROM PUBLIC",
    f"CREATE TRIGGER outbox_stamp_xact BEFORE INSERT OR UPDATE OF xact ON {SCHEMA}.outbox "
    "FOR EACH ROW EXECUTE FUNCTION m05_tools.outbox_stamp_xact()",
    # A registered tool schema version is never rewritten or removed, by anyone (oaf-kernel#167
    # ruling 8), but for a tenant's rows while M2 has claimed that tenant's purge.
    """CREATE FUNCTION m05_tools.tool_version_immutable() RETURNS trigger
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog AS $$
BEGIN
  -- Nested, so OLD.tenant_id is read only on the table that has it.
  IF TG_OP = 'DELETE' AND TG_TABLE_NAME = 'tenant_tool_versions' THEN
    IF COALESCE(oaf.tenant_purge_claimed(OLD.tenant_id), false) THEN
      RETURN OLD;
    END IF;
  END IF;
  RAISE EXCEPTION 'a registered tool schema version is immutable' USING ERRCODE = '42501';
END
$$""",
    f"REVOKE EXECUTE ON FUNCTION {SCHEMA}.tool_version_immutable() FROM PUBLIC",
    *(
        f"CREATE TRIGGER tool_version_immutable BEFORE UPDATE OR DELETE ON {SCHEMA}.{table} "
        "FOR EACH ROW EXECUTE FUNCTION m05_tools.tool_version_immutable()"
        for table in ("installation_tool_versions", "tenant_tool_versions")
    ),
)


def _walls() -> list[str]:
    statements: list[str] = []
    for table in TENANT_TABLES:
        wall = NO_DELEGATION_NO_LINK if table in JOB_TABLES else NO_DELEGATION_NO_JOB_NO_LINK
        statements += [
            f"ALTER TABLE {SCHEMA}.{table} ENABLE ROW LEVEL SECURITY",
            f"ALTER TABLE {SCHEMA}.{table} FORCE ROW LEVEL SECURITY",
            f"CREATE POLICY tenant_wall ON {SCHEMA}.{table} USING ({wall}) WITH CHECK ({wall})",
        ]
    return statements


# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    # Installation scope: the API reads, nobody writes (see the module docstring).
    "GRANT SELECT ON " + ", ".join(f"{SCHEMA}.{t}" for t in INSTALLATION_TABLES) + " TO oaf_app",
)


def upgrade() -> None:
    for statement in (*TABLES, *TRIGGERS, *_walls(), *GRANTS):
        op.execute(statement)


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
