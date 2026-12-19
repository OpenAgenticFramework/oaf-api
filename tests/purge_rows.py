# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Rows in every tenant table of M5, M6 and M15, planted as the cluster administrator (oaf-api#372).

Shared by the module purge tests and the grace-end purge run's, so "every table" means the same
thing in both. ``TENANT_TABLES`` is checked against the catalogue (``tenant_tables``), so a table
added to either module with a ``tenant_id`` column fails the purge tests until it is seeded here,
and through them until its module's purge deletes it.
"""

import uuid

import psycopg

TENANT_TABLES: dict[str, tuple[str, ...]] = {
    "m05_tools": (
        "connections",
        "oauth_apps",
        "oauth_flows",
        "tenant_packages",
        "tenant_tool_versions",
        "mcp_servers",
        "mcp_snapshots",
        "openapi_imports",
        "openapi_snapshots",
        "api_catalogue_settings",
        "catalogue_import_claims",
        # OpenAgenticFramework#671: emptied with the connection it names (delete cascade).
        "connection_assignments",
        "outbox",
    ),
    "m06_agents": (
        "agents",
        "agent_versions",
        "edit_locks",
        "threads",
        "thread_messages",
        "agent_test_snapshots",
        "version_references",
        "knowledge_sources",
        "knowledge_sets",
        "knowledge_set_sources",
        "knowledge_chunks",
        "notes",
        "agent_tests",
        "agent_test_results",
        "outbox",
        # OpenAgenticFramework#55: an agent's host grants.
        "host_grants",
    ),
    # oaf-api#52: M15's section 1, its purge landing with its tables.
    "m15_assistant": (
        "onboarding_profiles",
        "conversations",
        "turns",
        "changes",
        "outbox",
        # OpenAgenticFramework#572.
        "workspace_settings",
    ),
}


def tenant_tables(conn: psycopg.Connection, schema: str) -> set[str]:
    """Every ordinary table of ``schema`` with a ``tenant_id`` column, from the catalogue."""
    rows = conn.execute(
        "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id' "
        "AND NOT a.attisdropped WHERE n.nspname = %s AND c.relkind IN ('r', 'p')",
        (schema,),
    ).fetchall()
    return {r[0] for r in rows}


def counts(conn: psycopg.Connection, schema: str, tenant: uuid.UUID) -> dict[str, int]:
    out: dict[str, int] = {}
    for table in TENANT_TABLES[schema]:
        row = conn.execute(
            f"SELECT count(*) FROM {schema}.{table} WHERE tenant_id = %s",  # noqa: S608
            (tenant,),
        ).fetchone()
        assert row is not None
        out[table] = int(row[0])
    return out


def seed(conn: psycopg.Connection, schema: str, tenant: uuid.UUID) -> None:
    """One row of ``tenant`` in each table of ``schema`` (the administrator bypasses the wall)."""
    if schema == "m05_tools":
        seed_m05(conn, tenant)
        return
    if schema == "m15_assistant":
        seed_m15(conn, tenant)
        return
    seed_m06(conn, tenant)


def seed_all(conn: psycopg.Connection, tenant: uuid.UUID) -> None:
    for schema in TENANT_TABLES:
        seed(conn, schema, tenant)


def seed_m05(conn: psycopg.Connection, tenant: uuid.UUID) -> dict[str, uuid.UUID]:
    """One row of ``tenant`` in every M5 tenant table (oaf-api#39), and the ids of the parents."""
    ids = {
        k: uuid.uuid4()
        for k in (
            "connection",
            "app",
            "flow",
            "package",
            "server",
            "snapshot",
            "openapi_import",
            "openapi_snapshot",
        )
    }
    # Distinct per call, so one tenant can be seeded twice.
    tag = ids["package"].hex[:8]
    conn.execute(
        # The app it was consented through (oaf-api#43: a tenant app is recorded by id too).
        "INSERT INTO m05_tools.connections (id, tenant_id, name, kind, secret_id, oauth_app, "
        "oauth_app_id, created_by) VALUES (%s, %s, 'gh', 'github_oauth', %s, 'tenant', %s, "
        "'usr_x')",
        (ids["connection"], tenant, uuid.uuid4(), ids["app"]),
    )
    conn.execute(
        "INSERT INTO m05_tools.oauth_apps (id, tenant_id, provider, client_id, client_secret_id, "
        "created_by) VALUES (%s, %s, 'github', 'client', %s, 'usr_x')",
        (ids["app"], tenant, uuid.uuid4()),
    )
    conn.execute(
        "INSERT INTO m05_tools.oauth_flows (id, tenant_id, state_hash, connection_id, "
        "oauth_app_id, pkce_verifier_id, token_endpoint, redirect_after, started_by, expires_at) "
        "VALUES (%s, %s, encode(sha256(%s::bytea), 'hex'), %s, %s, %s, "
        "'https://github.com/login/oauth/access_token', '/connections', 'usr_x', "
        "now() + interval '10 minutes')",
        (
            ids["flow"],
            tenant,
            ids["flow"].hex.encode(),
            ids["connection"],
            ids["app"],
            uuid.uuid4(),
        ),
    )
    conn.execute(
        "INSERT INTO m05_tools.tenant_packages (id, tenant_id, publisher, name, version, "
        "identity_digest, manifest, archive_file_id, signature_file_ids, installed_by) "
        "VALUES (%s, %s, 'acme', %s, '1.0.0', %s, '{}'::jsonb, %s, ARRAY[%s]::uuid[], "
        "'usr_x')",
        (ids["package"], tenant, f"tools-{tag}", "sha256:" + "0" * 64, uuid.uuid4(), uuid.uuid4()),
    )
    conn.execute(
        "INSERT INTO m05_tools.mcp_servers (id, tenant_id, name, url, connection_id, created_by) "
        "VALUES (%s, %s, 'mcp', 'https://mcp.example.com/', %s, 'usr_x')",
        (ids["server"], tenant, ids["connection"]),
    )
    conn.execute(
        "INSERT INTO m05_tools.mcp_snapshots (id, tenant_id, mcp_server_id, tools, tool_count) "
        "VALUES (%s, %s, %s, '[]'::jsonb, 0)",
        (ids["snapshot"], tenant, ids["server"]),
    )
    conn.execute(
        "INSERT INTO m05_tools.tenant_tool_versions (tenant_id, tool_id, schema_version, source, "
        "package_id, publisher, descriptor) VALUES (%s, %s, 1, 'extension', %s, 'acme', "
        "'{}'::jsonb)",
        (tenant, f"acme.echo_{tag}", ids["package"]),
    )
    conn.execute(
        "INSERT INTO m05_tools.tenant_tool_versions (tenant_id, tool_id, schema_version, source, "
        "mcp_snapshot_id, descriptor) VALUES (%s, %s, 1, 'mcp', %s, '{}'::jsonb)",
        (tenant, f"mcp.search_{tag}", ids["snapshot"]),
    )
    # oaf-api#66: an OpenAPI import, its snapshot and a tool version it made.
    conn.execute(
        "INSERT INTO m05_tools.openapi_imports (id, tenant_id, name, document_url, connection_id, "
        "operations, current_snapshot_id, created_by) VALUES (%s, %s, 'api', "
        "'https://api.example.com/openapi.json', %s, ARRAY['getPet'], %s, 'usr_x')",
        (ids["openapi_import"], tenant, ids["connection"], ids["openapi_snapshot"]),
    )
    conn.execute(
        "INSERT INTO m05_tools.openapi_snapshots (id, tenant_id, openapi_import_id, "
        "document_digest, server_url, operations, tool_count) VALUES (%s, %s, %s, %s, "
        "'https://api.example.com', '[]'::jsonb, 0)",
        (ids["openapi_snapshot"], tenant, ids["openapi_import"], "sha256:" + "0" * 64),
    )
    conn.execute(
        "INSERT INTO m05_tools.tenant_tool_versions (tenant_id, tool_id, schema_version, source, "
        "openapi_snapshot_id, descriptor) VALUES (%s, %s, 1, 'openapi', %s, '{}'::jsonb)",
        (tenant, f"opi.get_pet_{tag}", ids["openapi_snapshot"]),
    )
    # OpenAgenticFramework#598: a catalogue setting and an approved import's claim, done.
    conn.execute(
        "INSERT INTO m05_tools.api_catalogue_settings (tenant_id, slug, enabled, revision, "
        "changed_by) VALUES (%s, %s, false, 2, 'usr_x')",
        (tenant, f"github-{tag}"),
    )
    conn.execute(
        "INSERT INTO m05_tools.catalogue_import_claims (tenant_id, approved_action_id, slug, "
        "content_hash, created_by_run, settings_revision, document_digest, state, "
        "openapi_import_id) VALUES (%s, %s, 'github', %s, 'run_x', 1, %s, 'done', %s)",
        (tenant, f"pa_{tag}", "0" * 64, "sha256:" + "0" * 64, ids["openapi_import"]),
    )
    conn.execute(
        "INSERT INTO m05_tools.connection_assignments (tenant_id, connection_id, target_kind, "
        "target_id, assigned_by) VALUES (%s, %s, 'agent', %s, 'usr_x')",
        (tenant, ids["connection"], f"agt_{tag}"),
    )
    conn.execute(
        "INSERT INTO m05_tools.outbox (tenant_id, type, actor_kind, actor_id, payload) "
        "VALUES (%s, 'tools.connection.created', 'user', 'usr_x', '{}'::jsonb)",
        (tenant,),
    )
    return ids


def seed_m06(conn: psycopg.Connection, tenant: uuid.UUID) -> dict[str, uuid.UUID]:
    """One row of ``tenant`` in every M6 tenant table (oaf-api#45), and the ids of the parents."""
    ids: dict[str, uuid.UUID] = {}

    def one(statement: str, *args: object) -> uuid.UUID:
        row = conn.execute(statement, args).fetchone()
        assert row is not None
        return uuid.UUID(str(row[0]))

    ids["agent"] = one(
        "INSERT INTO m06_agents.agents (tenant_id, name, created_by) "
        "VALUES (%s, 'a', 'usr_x') RETURNING id",
        tenant,
    )
    conn.execute(
        "INSERT INTO m06_agents.agent_versions (tenant_id, agent_id, version, definition, "
        "created_by) VALUES (%s, %s, 1, '{}'::jsonb, 'usr_x')",
        (tenant, ids["agent"]),
    )
    conn.execute(
        "INSERT INTO m06_agents.edit_locks (tenant_id, agent_id, holder_user_id) "
        "VALUES (%s, %s, 'usr_x')",
        (tenant, ids["agent"]),
    )
    ids["thread"] = one(
        "INSERT INTO m06_agents.threads (tenant_id, agent_id, creator_user_id, thread_key) "
        "VALUES (%s, %s, 'usr_x', 'k') RETURNING id",
        tenant,
        ids["agent"],
    )
    conn.execute(
        "INSERT INTO m06_agents.thread_messages (tenant_id, thread_id, seq, run_id, role, text) "
        "VALUES (%s, %s, 1, 'run_x', 'user', 'hi')",
        (tenant, ids["thread"]),
    )
    ids["snapshot"] = one(
        "INSERT INTO m06_agents.agent_test_snapshots (tenant_id, agent_id, draft_revision, "
        "definition, created_by) VALUES (%s, %s, 1, '{}'::jsonb, 'usr_x') RETURNING id",
        tenant,
        ids["agent"],
    )
    conn.execute(
        "INSERT INTO m06_agents.version_references (tenant_id, referrer_kind, referrer_id, "
        "referrer_version, agent_id, version) VALUES (%s, 'workflow', 'wf_x', 1, %s, 1)",
        (tenant, ids["agent"]),
    )
    ids["source"] = one(
        "INSERT INTO m06_agents.knowledge_sources (tenant_id, agent_id, kind, name, body, "
        "created_by) VALUES (%s, %s, 'text', 'notes', 'some text', 'usr_x') RETURNING id",
        tenant,
        ids["agent"],
    )
    ids["set"] = one(
        "INSERT INTO m06_agents.knowledge_sets (tenant_id, agent_id, source_digest, mode) "
        "VALUES (%s, %s, 'sha256:x', 'indexed') RETURNING id",
        tenant,
        ids["agent"],
    )
    conn.execute(
        "INSERT INTO m06_agents.knowledge_set_sources (tenant_id, knowledge_set_id, source_id, "
        "source_name) VALUES (%s, %s, %s, 'planted')",
        (tenant, ids["set"], ids["source"]),
    )
    conn.execute(
        "INSERT INTO m06_agents.knowledge_chunks (tenant_id, knowledge_set_id, source_id, "
        "chunk_no, text, tokens, tsv, embedding, embedding_model) VALUES (%s, %s, %s, 0, "
        "'some text', 2, to_tsvector('simple', 'some text'), '[0.5,0.25,1]', 'embed-x')",
        (tenant, ids["set"], ids["source"]),
    )
    conn.execute(
        "INSERT INTO m06_agents.notes (tenant_id, agent_id, thread_id, text, run_id) "
        "VALUES (%s, %s, %s, 'a fact', 'run_x')",
        (tenant, ids["agent"], ids["thread"]),
    )
    ids["test"] = one(
        "INSERT INTO m06_agents.agent_tests (tenant_id, agent_id, name, test_case, created_by) "
        "VALUES (%s, %s, 't', '{}'::jsonb, 'usr_x') RETURNING id",
        tenant,
        ids["agent"],
    )
    conn.execute(
        "INSERT INTO m06_agents.agent_test_results (tenant_id, agent_id, test_id, "
        "draft_revision, run_id, passed) VALUES (%s, %s, %s, 1, 'run_x', true)",
        (tenant, ids["agent"], ids["test"]),
    )
    conn.execute(
        "INSERT INTO m06_agents.outbox (tenant_id, type, actor_kind, actor_id, payload) "
        "VALUES (%s, 'agents.agent.created', 'user', 'usr_x', '{}'::jsonb)",
        (tenant,),
    )
    conn.execute(
        "INSERT INTO m06_agents.host_grants (tenant_id, agent_id, host, granted_by, from_run_id) "
        "VALUES (%s, %s, 'planted.example.test', 'usr_' || repeat('0', 32), 'run_x')",
        (tenant, ids["agent"]),
    )
    return ids


def seed_m15(conn: psycopg.Connection, tenant: uuid.UUID) -> uuid.UUID:
    """One row of ``tenant`` in every M15 tenant table (oaf-api#52); the conversation's id."""
    conversation = uuid.uuid4()
    run = f"run_{uuid.uuid4().hex}"
    user = f"usr_{uuid.uuid4().hex}"
    conn.execute(
        "INSERT INTO m15_assistant.onboarding_profiles (tenant_id, user_id) VALUES (%s, %s)",
        (tenant, user),
    )
    conn.execute(
        "INSERT INTO m15_assistant.conversations (tenant_id, id, user_id, mode, run_id) "
        "VALUES (%s, %s, %s, 'build_agent', %s)",
        (tenant, conversation, user, run),
    )
    conn.execute(
        "INSERT INTO m15_assistant.turns (tenant_id, conversation_id, seq, run_id, message) "
        "VALUES (%s, %s, 1, %s, '{}'::jsonb)",
        (tenant, conversation, run),
    )
    conn.execute(
        "INSERT INTO m15_assistant.changes (tenant_id, conversation_id, request_id, "
        "operation_id, target_kind, target_id, revision_after) "
        "VALUES (%s, %s, 'req_x', 'createAgent', 'agent', 'agt_x', 1)",
        (tenant, conversation),
    )
    conn.execute(
        "INSERT INTO m15_assistant.outbox (tenant_id, type, actor_kind, actor_id, payload) "
        "VALUES (%s, 'assistant.conversation.started', 'user', %s, '{}'::jsonb)",
        (tenant, user),
    )
    conn.execute(
        "INSERT INTO m15_assistant.workspace_settings "
        "(tenant_id, act_without_asking, changed_by, changed_at) VALUES (%s, true, %s, now())",
        (tenant, user),
    )
    return conversation
