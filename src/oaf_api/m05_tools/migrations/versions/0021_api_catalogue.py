# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's API catalogue (contract M05 *Amendments (2026-11-27, OpenAgenticFramework#598)*, part B).

Three tables and three columns:

* ``api_catalogue`` (installation): the curated, shipped APIs a workspace can turn into tools,
  each pinned by the ``sha256:`` digest of the exact bytes of its shipped document (B2). Written
  only by migrations, as ``connection_kinds`` is (``0007_connection_kinds_seed``): this revision
  writes the GitHub entry, out here rather than read from ``m05_tools/shipped_apis/github.json``
  at upgrade time, so what a revision writes never changes after it ships;
  ``tests/m05/test_api_catalogue_shipped.py`` holds the row, the entry file and the document's
  digest equal. A later release that ships a new document updates the row in its own revision.
  ``oaf_app`` holds ``SELECT`` alone, so no tenant credential writes installation scope.
* ``api_catalogue_settings`` (tenant): per workspace, whether an entry is on, and its revision
  (no row means the entry's ``default_enabled`` at revision 1).
* ``catalogue_import_claims`` (tenant): one row per approved assistant import, so a retry
  finishes it without a second approval and two concurrent calls import once (B3).

``openapi_imports`` gains ``catalogue_entry`` (the slug, or null for a document import),
``catalogue_connection`` (the connection a catalogue import was made for, kept when the
connection is deleted so the one-import-per-pair rule still holds) and ``document_digest`` (the
digest of the bytes the import last parsed). ``connections`` gains ``allows_imported_operations``
(B3, default false), which only ``updateConnection`` sets.

Both tenant tables stand behind the wall every M05 tenant table but ``connections``,
``oauth_apps`` and ``outbox`` has (no delegation, no ``job``, no ``file_link``). The purge is
replaced in place by its owner to empty them.
"""

import json
from typing import Any

import sqlalchemy as sa
from alembic import op

revision = "0021_api_catalogue"
down_revision = "0020_platform_install"
branch_labels = None
depends_on = None

SCHEMA = "m05_tools"

NO_DELEGATION_NO_JOB_NO_LINK = (
    "tenant_id = (SELECT oaf.current_tenant()) "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'delegation' "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'job' "
    "AND (SELECT oaf.current_credential_kind()) IS DISTINCT FROM 'file_link'"
)

NEW_TENANT_TABLES = ("api_catalogue_settings", "catalogue_import_claims")

#: M05 section 4's event types, exactly: ``0005_tools``' nine and the catalogue's setting change.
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
    "tools.api_catalogue.entry_updated",
)

_SLUG = "^[a-z0-9][a-z0-9-]{0,62}$"
_DIGEST = "^sha256:[0-9a-f]{64}$"

TABLES: tuple[str, ...] = (
    f"""
    CREATE TABLE {SCHEMA}.api_catalogue (
        slug text PRIMARY KEY CHECK (slug ~ '{_SLUG}'),
        title text NOT NULL CHECK (length(title) BETWEEN 1 AND 120),
        description text NOT NULL CHECK (length(description) <= 2000),
        keywords text[] NOT NULL CHECK (cardinality(keywords) <= 16),
        server_host text NOT NULL CHECK (length(server_host) BETWEEN 1 AND 253),
        upstream jsonb NOT NULL CHECK (jsonb_typeof(upstream) = 'object'),
        document_digest text NOT NULL CHECK (document_digest ~ '{_DIGEST}'),
        operations jsonb NOT NULL
            CHECK (jsonb_typeof(operations) = 'array' AND jsonb_array_length(operations) > 0),
        connection_kinds text[] NOT NULL,
        default_enabled boolean NOT NULL,
        updated_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.api_catalogue_settings (
        tenant_id uuid NOT NULL,
        slug text NOT NULL CHECK (slug ~ '{_SLUG}'),
        enabled boolean NOT NULL,
        revision integer NOT NULL CHECK (revision >= 2),
        changed_by text NOT NULL CHECK (length(changed_by) BETWEEN 1 AND 80),
        changed_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, slug)
    )
    """,
    f"""
    CREATE TABLE {SCHEMA}.catalogue_import_claims (
        tenant_id uuid NOT NULL,
        approved_action_id text NOT NULL CHECK (length(approved_action_id) BETWEEN 1 AND 80),
        slug text NOT NULL CHECK (slug ~ '{_SLUG}'),
        content_hash text NOT NULL CHECK (content_hash ~ '^[0-9a-f]{{64}}$'),
        created_by_run text NOT NULL CHECK (length(created_by_run) BETWEEN 1 AND 80),
        settings_revision integer NOT NULL CHECK (settings_revision >= 1),
        document_digest text NOT NULL CHECK (document_digest ~ '{_DIGEST}'),
        state text NOT NULL CHECK (state IN ('claimed', 'done')),
        openapi_import_id uuid,
        at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant_id, approved_action_id),
        CHECK ((state = 'done') = (openapi_import_id IS NOT NULL)),
        FOREIGN KEY (tenant_id, openapi_import_id)
            REFERENCES {SCHEMA}.openapi_imports (tenant_id, id)
    )
    """,
    f"ALTER TABLE {SCHEMA}.openapi_imports "
    f"ADD COLUMN catalogue_entry text CHECK (catalogue_entry ~ '{_SLUG}'), "
    "ADD COLUMN catalogue_connection uuid, "
    f"ADD COLUMN document_digest text CHECK (document_digest ~ '{_DIGEST}'), "
    "ADD CONSTRAINT openapi_imports_catalogue_connection "
    "CHECK (catalogue_entry IS NOT NULL OR catalogue_connection IS NULL)",
    # A document import names exactly one document; a catalogue import names none (its document
    # is the shipped one). Replaces 0018's unnamed check, which Postgres named this way.
    f"ALTER TABLE {SCHEMA}.openapi_imports DROP CONSTRAINT openapi_imports_check, "
    "ADD CONSTRAINT openapi_imports_document CHECK (CASE WHEN catalogue_entry IS NULL "
    "THEN (document_file_id IS NULL) <> (document_url IS NULL) "
    "ELSE document_file_id IS NULL AND document_url IS NULL END)",
    # One live import per (entry, connection or none) in a workspace (B3).
    f"CREATE UNIQUE INDEX openapi_imports_one_per_catalogue_pair ON {SCHEMA}.openapi_imports "
    "(tenant_id, catalogue_entry, catalogue_connection) NULLS NOT DISTINCT "
    "WHERE catalogue_entry IS NOT NULL AND deleted_at IS NULL",
    f"ALTER TABLE {SCHEMA}.connections "
    "ADD COLUMN allows_imported_operations boolean NOT NULL DEFAULT false",
    # Section 4 gains ``tools.api_catalogue.entry_updated``: 0005's list, and it.
    f"ALTER TABLE {SCHEMA}.outbox DROP CONSTRAINT outbox_type_check, "
    "ADD CONSTRAINT outbox_type_check CHECK (type IN ("
    + ", ".join(f"'{t}'" for t in EVENT_TYPES)
    + "))",
)


def _walls() -> list[str]:
    statements: list[str] = []
    for table in NEW_TENANT_TABLES:
        statements += [
            f"ALTER TABLE {SCHEMA}.{table} ENABLE ROW LEVEL SECURITY",
            f"ALTER TABLE {SCHEMA}.{table} FORCE ROW LEVEL SECURITY",
            f"CREATE POLICY tenant_wall ON {SCHEMA}.{table} "
            f"USING ({NO_DELEGATION_NO_JOB_NO_LINK}) WITH CHECK ({NO_DELEGATION_NO_JOB_NO_LINK})",
        ]
    return statements


# At module level, so the guard's attribution test can read them.
GRANTS: tuple[str, ...] = (
    f"GRANT SELECT ON {SCHEMA}.api_catalogue TO oaf_app",
    f"GRANT SELECT ON {SCHEMA}.api_catalogue_settings TO oaf_app",
    "GRANT INSERT (tenant_id, slug, enabled, revision, changed_by) "
    f"ON {SCHEMA}.api_catalogue_settings TO oaf_app",
    "GRANT UPDATE (enabled, revision, changed_by, changed_at) "
    f"ON {SCHEMA}.api_catalogue_settings TO oaf_app",
    f"GRANT SELECT, DELETE ON {SCHEMA}.catalogue_import_claims TO oaf_app",
    "GRANT INSERT (tenant_id, approved_action_id, slug, content_hash, created_by_run, "
    f"settings_revision, document_digest, state) ON {SCHEMA}.catalogue_import_claims TO oaf_app",
    f"GRANT UPDATE (state, openapi_import_id) ON {SCHEMA}.catalogue_import_claims TO oaf_app",
    "GRANT INSERT (catalogue_entry, catalogue_connection, document_digest) "
    f"ON {SCHEMA}.openapi_imports TO oaf_app",
    f"GRANT UPDATE (document_digest) ON {SCHEMA}.openapi_imports TO oaf_app",
    f"GRANT UPDATE (allows_imported_operations) ON {SCHEMA}.connections TO oaf_app",
    # The purge owner, for purge_tenant_rows alone.
    f"GRANT SELECT, DELETE ON {SCHEMA}.api_catalogue_settings, "
    f"{SCHEMA}.catalogue_import_claims TO oaf_purge",
)

# The purge, replaced in place as its owner: ``0018``'s, with the two new tables emptied first
# (a claim names an import, so it goes before the imports).
PURGE = """CREATE OR REPLACE FUNCTION m05_tools.purge_tenant_rows(p_tenant uuid)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_tenant IS NULL OR NOT COALESCE(oaf.tenant_purge_claimed(p_tenant), false) THEN
    RAISE EXCEPTION 'purge_tenant_rows: the purge is not claimed' USING ERRCODE = '42501';
  END IF;
  DELETE FROM m05_tools.catalogue_import_claims k WHERE k.tenant_id = p_tenant;
  DELETE FROM m05_tools.api_catalogue_settings g WHERE g.tenant_id = p_tenant;
  DELETE FROM m05_tools.outbox o WHERE o.tenant_id = p_tenant;
  DELETE FROM m05_tools.tenant_tool_versions v WHERE v.tenant_id = p_tenant;
  DELETE FROM m05_tools.mcp_snapshots s WHERE s.tenant_id = p_tenant;
  DELETE FROM m05_tools.mcp_servers m WHERE m.tenant_id = p_tenant;
  DELETE FROM m05_tools.openapi_snapshots n WHERE n.tenant_id = p_tenant;
  DELETE FROM m05_tools.openapi_imports i WHERE i.tenant_id = p_tenant;
  DELETE FROM m05_tools.tenant_packages p WHERE p.tenant_id = p_tenant;
  DELETE FROM m05_tools.oauth_flows f WHERE f.tenant_id = p_tenant;
  DELETE FROM m05_tools.oauth_apps a WHERE a.tenant_id = p_tenant;
  DELETE FROM m05_tools.connections c WHERE c.tenant_id = p_tenant;
END
$$"""

REPLACEMENT: tuple[str, ...] = (
    "GRANT oaf_purge TO oaf_owner WITH INHERIT FALSE, SET TRUE",
    f"GRANT CREATE ON SCHEMA {SCHEMA} TO oaf_purge",
    "SET ROLE oaf_purge",
    PURGE,
    "RESET ROLE",
    f"REVOKE CREATE ON SCHEMA {SCHEMA} FROM oaf_purge",
    "REVOKE oaf_purge FROM oaf_owner",
)

#: The shipped GitHub entry, exactly as ``m05_tools/shipped_apis/github.json`` holds it.
GITHUB: dict[str, Any] = {
    "connection_kinds": ["github_token"],
    "default_enabled": True,
    "description": "Public repositories, organisations, users, releases, issues and pull requests "
    "on GitHub, with their stars, languages and contributors.",
    "document_digest": "sha256:89f5179331dc2d3013bcf2eae8273c980be77272a0eb9eed12b1aeb257b2bbe9",
    "keywords": [
        "github",
        "repository",
        "repo",
        "organization",
        "organisation",
        "org",
        "star",
        "stargazer",
        "release",
        "issue",
        "pull",
        "user",
        "contributor",
        "language",
        "tag",
        "git",
    ],
    "operations": [
        {
            "effect": "read",
            "key": "orgs/get",
            "method": "GET",
            "needs_connection": False,
            "path": "/orgs/{org}",
            "summary": "Get an organization",
        },
        {
            "effect": "read",
            "key": "repos/list-for-org",
            "method": "GET",
            "needs_connection": False,
            "path": "/orgs/{org}/repos",
            "summary": "List organization repositories",
        },
        {
            "effect": "read",
            "key": "repos/list-for-user",
            "method": "GET",
            "needs_connection": False,
            "path": "/users/{username}/repos",
            "summary": "List repositories for a user",
        },
        {
            "effect": "read",
            "key": "repos/get",
            "method": "GET",
            "needs_connection": False,
            "path": "/repos/{owner}/{repo}",
            "summary": "Get a repository",
        },
        {
            "effect": "read",
            "key": "repos/list-languages",
            "method": "GET",
            "needs_connection": False,
            "path": "/repos/{owner}/{repo}/languages",
            "summary": "List repository languages",
        },
        {
            "effect": "read",
            "key": "repos/list-contributors",
            "method": "GET",
            "needs_connection": False,
            "path": "/repos/{owner}/{repo}/contributors",
            "summary": "List repository contributors",
        },
        {
            "effect": "read",
            "key": "repos/list-tags",
            "method": "GET",
            "needs_connection": False,
            "path": "/repos/{owner}/{repo}/tags",
            "summary": "List repository tags",
        },
        {
            "effect": "read",
            "key": "repos/list-releases",
            "method": "GET",
            "needs_connection": False,
            "path": "/repos/{owner}/{repo}/releases",
            "summary": "List releases",
        },
        {
            "effect": "read",
            "key": "repos/get-latest-release",
            "method": "GET",
            "needs_connection": False,
            "path": "/repos/{owner}/{repo}/releases/latest",
            "summary": "Get the latest release",
        },
        {
            "effect": "read",
            "key": "search/repos",
            "method": "GET",
            "needs_connection": False,
            "path": "/search/repositories",
            "summary": "Search repositories",
        },
        {
            "effect": "read",
            "key": "issues/list-for-repo",
            "method": "GET",
            "needs_connection": False,
            "path": "/repos/{owner}/{repo}/issues",
            "summary": "List repository issues",
        },
        {
            "effect": "read",
            "key": "pulls/list",
            "method": "GET",
            "needs_connection": False,
            "path": "/repos/{owner}/{repo}/pulls",
            "summary": "List pull requests",
        },
        {
            "effect": "read",
            "key": "users/get-by-username",
            "method": "GET",
            "needs_connection": False,
            "path": "/users/{username}",
            "summary": "Get a user",
        },
        {
            "effect": "read",
            "key": "activity/list-stargazers-for-repo",
            "method": "GET",
            "needs_connection": False,
            "path": "/repos/{owner}/{repo}/stargazers",
            "summary": "List stargazers",
        },
    ],
    "server_host": "api.github.com",
    "slug": "github",
    "title": "GitHub",
    "upstream": {
        "commit": "869757e24bdc58c7170ae45b2f8910823d8e371f",
        "source": "https://github.com/github/rest-api-description",
        "version": "1.1.4",
    },
}

INSERT = (
    "INSERT INTO m05_tools.api_catalogue (slug, title, description, keywords, server_host, "
    "upstream, document_digest, operations, connection_kinds, default_enabled) "
    "VALUES (:slug, :title, :description, :keywords, :server_host, CAST(:upstream AS jsonb), "
    ":document_digest, CAST(:operations AS jsonb), :connection_kinds, :default_enabled)"
)


def seed_params(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "slug": entry["slug"],
        "title": entry["title"],
        "description": entry["description"],
        "keywords": list(entry["keywords"]),
        "server_host": entry["server_host"],
        "upstream": json.dumps(entry["upstream"], sort_keys=True),
        "document_digest": entry["document_digest"],
        "operations": json.dumps(entry["operations"], sort_keys=True),
        "connection_kinds": list(entry["connection_kinds"]),
        "default_enabled": entry["default_enabled"],
    }


def upgrade() -> None:
    for statement in (*TABLES, *_walls(), *GRANTS, *REPLACEMENT):
        op.execute(statement)
    op.execute(sa.text(INSERT).bindparams(**seed_params(GITHUB)))


def downgrade() -> None:
    raise NotImplementedError("no down-migrations: rollback is a restore (ADR 0010 point 9)")
