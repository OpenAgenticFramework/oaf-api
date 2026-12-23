# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Two tenants, A and B, each with rows in every phase 1 tenant table of the manifest.

The suite over them is the ADR 0014 phase 1 gate: nothing A can reach — through the public API or
through SQL under its own scoped transaction — shows a row or a planted value of B.

**Where the rows come from, and why it is two places.**

* **Through the real modules** (``RealObservabilityHarness``, which carries the real M1 and the
  real M13, and ``RealVaultHarness``, the real vault on the same database): a member, a session, an
  API key, an invitation, the audit entries those writes make, a queued email, and a real sealed
  secret. These are the rows a tenant's own use of the platform writes, so the wall is measured
  around what the code really stores.
* **Planted as the cluster administrator** (``PLANTS``): one row in each remaining tenant table.
  Phase 1 ships no code path to several of them — ``run_scopes`` is M9's, ``rate_limit_counters``
  is the gateway limiter's, each module's ``outbox`` is written by its own events — and the
  database-layer question is not how a row arrived but whether the wall hides it. A table left
  unplanted passes every assertion below by having nothing to hide, which is the one way this
  suite can be green and prove nothing. ``World.planted_in`` is **measured** after seeding and
  ``test_db_layer`` asserts that inventory, so an empty sweep cannot pass for a clean one.

Both tenants are seeded identically, so every assertion has its mirror: whatever A must not see of
B, B must not see of A.
"""

import importlib.util
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

import psycopg
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.ids import from_uuid, to_uuid
from pydantic import SecretStr

from oaf_api.db.guard.manifest import (
    EXTERNAL_MODULES,
    GLOBAL_TABLES,
    M06_THREAD_MESSAGES_WALL,
    M06_THREAD_MESSAGES_WALL_MEMORY,
    M06_THREADS_WALL,
    M06_THREADS_WALL_MEMORY,
    NO_DELEGATION_NO_JOB_NO_LINK_WALL,
    NO_DELEGATION_NO_LINK_WALL,
    NO_DELEGATION_WALL,
    OWN_ROW_WALL_NO_LINK,
    PHASE_HEADS,
    TABLES,
    TENANT_WALL_NO_LINK,
)
from oaf_api.db.migrations import MIGRATION_PACKAGES
from tests.dbsupport import Install
from tests.m03.harness import RealVaultHarness
from tests.m13.harness import RealObservabilityHarness

# The pinned policy of a tenant table, with the wall column cut out of it. Read from the manifest
# rather than assumed to be ``tenant_id``: ``m02_tenancy.tenants`` is walled on its own ``id``, and
# a table that changes which column carries the tenant must not quietly fall out of the sweep.
_WALL_HEAD = "("
_WALL_TAIL = " = ( SELECT oaf.current_tenant() AS current_tenant))"


#: The owner-scoped walls (M6's threads, S32, and as memory widened them, oaf-api#50), each opening
#: with the tenant equality.
OWNER_WALLS = frozenset(
    {
        M06_THREADS_WALL,
        M06_THREAD_MESSAGES_WALL,
        M06_THREADS_WALL_MEMORY,
        M06_THREAD_MESSAGES_WALL_MEMORY,
    }
)
_OWNER_WALL_HEAD = "tenant_id = ( SELECT oaf.current_tenant() AS current_tenant)) AND "
#: Phase 2's walls in this tree (M18's three tables and M3's ``file_keys``): the tenant equality on
#: ``tenant_id``, AND-ed with which credential kinds -- or which ``file_link`` -- the row admits.
_TENANT_AND_HEAD = "((" + _OWNER_WALL_HEAD


def landed_here(module: str, phase: int) -> bool:
    """Whether this tree ships the revision that lands ``module`` at ``phase`` (``PHASE_HEADS``).

    Read from the migration package on disk, not from a list: the day a module's landing revision
    ships, its tables join the sweep, and the plant below must exist for them or
    ``test_the_seeding_really_planted_rows_in_every_table_the_sweep_reads`` names the table.
    """
    head = PHASE_HEADS.get(module, {}).get(phase)
    package = MIGRATION_PACKAGES.get(module)
    if head is None or package is None:
        return False
    spec = importlib.util.find_spec(package)
    if spec is None or spec.origin is None:
        return False
    return (Path(spec.origin).parent / "versions" / f"{head}.py").exists()


def tenant_tables() -> dict[str, str]:
    """Every tenant table of the manifest, mapped to the column its pinned policy walls on.

    Tables of an external module are left out: another repository migrates them, this database
    never runs that chain, and so there is no table here to plant a row in or read a wall from.
    So are tables of a module that has not landed at their phase (``PHASE_HEADS``).
    """
    out: dict[str, str] = {}
    for qualified, pin in TABLES.items():
        module = qualified.partition(".")[0]
        if qualified in GLOBAL_TABLES or module in EXTERNAL_MODULES:
            continue
        if pin.phase in PHASE_HEADS.get(module, {}) and not landed_here(module, pin.phase):
            # Held back by the landing rule until its module lands (oaf-api#25): the table does
            # not exist here yet. The task that lands it brings it into this sweep with its plant.
            continue
        policy = pin.policy
        if pin.phase > 1:
            # A landed phase 2 table (oaf-api#38): M18's ``files``, ``file_links`` and ``outbox``
            # and M3's ``file_keys``, each the tenant equality AND-ed with the kinds it admits.
            assert policy.startswith(_TENANT_AND_HEAD), (
                f"{qualified}: a phase 2 wall this suite cannot read the column of: {policy!r}"
            )
            out[qualified] = "tenant_id"
            continue
        if policy in (
            NO_DELEGATION_WALL,
            NO_DELEGATION_NO_LINK_WALL,
            NO_DELEGATION_NO_JOB_NO_LINK_WALL,
            TENANT_WALL_NO_LINK,
        ):
            # The tenant wall on tenant_id less a delegation (oaf-api#126), a file_link
            # (oaf-api#391), or both, and M6's less a job as well (oaf-api#45): the same wall
            # column.
            out[qualified] = "tenant_id"
            continue
        if policy == OWN_ROW_WALL_NO_LINK:
            # M2's ``tenants``, walled on its own id, less a file_link (oaf-api#391).
            out[qualified] = "id"
            continue
        if policy in OWNER_WALLS:
            # M6's threads (S32): the owner's wall, which is the tenant equality on tenant_id
            # AND-ed with who in the tenant may reach the row; the wall column is still tenant_id.
            assert policy.startswith(f"(({_OWNER_WALL_HEAD}")
            out[qualified] = "tenant_id"
            continue
        assert policy.startswith(_WALL_HEAD) and policy.endswith(_WALL_TAIL), (
            f"{qualified}: the pinned policy is not one equality on oaf.current_tenant(); this "
            f"suite reads the wall column out of it and cannot read {policy!r}"
        )
        out[qualified] = policy[len(_WALL_HEAD) : -len(_WALL_TAIL)]
    return out


# One row per tenant table that phase 1 has no module path to, planted as the cluster
# administrator. ``%(t)s`` is the tenant, ``%(marker)s`` a string unique to it, ``%(u1)s``…
# ``%(u9)s`` fresh uuids, ``%(issuer)s`` the credential id of the tenant's owner session,
# ``%(secret)s`` the tenant's real sealed secret, and ``%(other)s`` a tenant that is neither A
# nor B — the two tables with a ``publisher_tenant_id <> tenant_id`` check need a third one.
# The order is the insertion order: a foreign key inside a module is satisfied by the row above.
PLANTS: dict[str, str] = {
    "m01_identity.resources": (
        "INSERT INTO m01_identity.resources (tenant_id, kind, id, created_by) "
        "VALUES (%(t)s, 'agent', %(marker)s, 'usr_planted')"
    ),
    # The run's scope names the planted thread (``u7``), as M9 records it for a run with memory:
    # M6's thread walls bind a run to that thread (oaf-api#50), so its turns are the run's own.
    "m01_identity.run_scopes": (
        "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by, "
        "thread_id) VALUES (%(t)s, %(u1)s, %(marker)s, 'usr_planted', "
        "'thr_' || replace(%(u7)s::text, '-', ''))"
    ),
    "m01_identity.teams": (
        "INSERT INTO m01_identity.teams (tenant_id, id, name) VALUES (%(t)s, %(u2)s, %(marker)s)"
    ),
    "m01_identity.team_members": (
        "INSERT INTO m01_identity.team_members (tenant_id, team_id, membership_id) "
        "VALUES (%(t)s, %(u2)s, %(u3)s)"
    ),
    "m01_identity.shares": (
        "INSERT INTO m01_identity.shares (tenant_id, id, target_kind, target_id, actions, team_id)"
        " VALUES (%(t)s, %(u4)s, 'agent', %(marker)s, ARRAY['definitions.read'], %(u2)s)"
    ),
    "m01_identity.tenant_auth_policy": (
        "INSERT INTO m01_identity.tenant_auth_policy (tenant_id) VALUES (%(t)s)"
    ),
    "m01_identity.outbox": (
        "INSERT INTO m01_identity.outbox (tenant_id, event_id, type, actor, payload) "
        "VALUES (%(t)s, %(u1)s, 'identity.team.created', "
        """'{"kind": "user", "id": "usr_planted"}', """
        "jsonb_build_object('marker', %(marker)s::text))"
    ),
    "m02_tenancy.outbox": (
        "INSERT INTO m02_tenancy.outbox (tenant_id, id, type, actor_kind, actor_id, payload) "
        "VALUES (%(t)s, %(u1)s, 'tenancy.tenant.created', 'user', 'usr_planted', "
        "jsonb_build_object('marker', %(marker)s::text))"
    ),
    "m02_tenancy.exports": (
        "INSERT INTO m02_tenancy.exports (tenant_id, id, requested_by, state) "
        "VALUES (%(t)s, %(u1)s, %(marker)s, 'queued')"
    ),
    "m02_tenancy.delegations": (
        "INSERT INTO m02_tenancy.delegations (tenant_id, id, publisher_tenant_id, actions, "
        "issued_to, expires_at, installation_id) VALUES (%(t)s, %(u1)s, %(other)s, "
        "ARRAY['definitions.read'], %(marker)s, now() + interval '1 day', %(u2)s)"
    ),
    "m02_tenancy.support_grants": (
        "INSERT INTO m02_tenancy.support_grants (tenant_id, id, publisher_tenant_id, actions, "
        "reason, requested_by, state, duration) VALUES (%(t)s, %(u1)s, %(other)s, "
        "ARRAY['definitions.read'], %(marker)s, 'usr_planted', 'requested', interval '1 day')"
    ),
    "m03_vault.secret_access_log": (
        "INSERT INTO m03_vault.secret_access_log (tenant_id, secret_id, service_identity, reason) "
        "VALUES (%(t)s, %(u1)s, 'oaf-runner', %(marker)s)"
    ),
    "m03_vault.outbox": (
        "INSERT INTO m03_vault.outbox (tenant_id, id, type, actor_kind, actor_id, payload) "
        "VALUES (%(t)s, %(u1)s, 'vault.secret.created', 'user', 'usr_planted', "
        "jsonb_build_object('marker', %(marker)s::text))"
    ),
    # M4 (oaf-api#17). Planted rather than written through the service: this harness carries no
    # M4, and the database-layer question is whether the wall hides a row, not how it arrived.
    # ``providers`` comes first, because ``models`` names it by foreign key.
    "m04_providers.providers": (
        "INSERT INTO m04_providers.providers (tenant_id, id, kind, protocol, name, status, "
        "created_by) VALUES (%(t)s, %(u1)s, 'openai', 'openai_chat', %(marker)s, 'untested', "
        "'usr_planted')"
    ),
    "m04_providers.models": (
        "INSERT INTO m04_providers.models (tenant_id, provider_id, model_name, ordinal, "
        "capabilities) VALUES (%(t)s, %(u1)s, %(marker)s, 0, '{}'::jsonb)"
    ),
    "m04_providers.model_defaults": (
        "INSERT INTO m04_providers.model_defaults (tenant_id, fallback_order) VALUES (%(t)s, "
        "jsonb_build_array(jsonb_build_object('provider_id', %(u1)s::text, 'model_name', "
        "%(marker)s::text)))"
    ),
    "m04_providers.spend_limits": (
        "INSERT INTO m04_providers.spend_limits (tenant_id, period, amount, currency) "
        "VALUES (%(t)s, 'day', 1, 'USD')"
    ),
    "m04_providers.spend_limit_notices": (
        "INSERT INTO m04_providers.spend_limit_notices (tenant_id, period, period_key) "
        "VALUES (%(t)s, 'day', '2026-11-04')"
    ),
    "m04_providers.usage_records": (
        "INSERT INTO m04_providers.usage_records (tenant_id, source, call_id, run_id, "
        "version_ref, provider_id, requested_model, latency_ms, status, at) "
        "VALUES (%(t)s, 'broker', %(marker)s, %(u2)s, %(marker)s, %(u1)s, %(marker)s, 1, 'ok', "
        "now())"
    ),
    "m04_providers.outbox": (
        "INSERT INTO m04_providers.outbox (tenant_id, id, type, actor_kind, actor_id, payload) "
        "VALUES (%(t)s, %(u1)s, 'provider.provider.created', 'user', 'usr_planted', "
        "jsonb_build_object('marker', %(marker)s::text))"
    ),
    # M6 (the thin slice's S3, oaf-api#291). Planted rather than written through the service: this
    # harness carries no M4, so a publish could not resolve a model, and the database-layer
    # question is whether the wall hides a row and not how it arrived. ``agents`` comes first,
    # because the other two name it by foreign key.
    "m06_agents.agents": (
        "INSERT INTO m06_agents.agents (tenant_id, id, name, prompt, created_by) "
        "VALUES (%(t)s, %(u5)s, %(marker)s, %(marker)s, 'usr_planted')"
    ),
    "m06_agents.agent_versions": (
        "INSERT INTO m06_agents.agent_versions (tenant_id, agent_id, version, definition, "
        "created_by) VALUES (%(t)s, %(u5)s, 1, "
        "jsonb_build_object('marker', %(marker)s::text), 'usr_planted')"
    ),
    "m06_agents.edit_locks": (
        "INSERT INTO m06_agents.edit_locks (tenant_id, agent_id, holder_user_id) "
        "VALUES (%(t)s, %(u5)s, 'usr_planted')"
    ),
    # M6's threads (S32, oaf-api#326): one thread of the planted agent, keyed by the marker, and
    # one turn whose text is the marker, so a list or a read that crossed the wall carries it. Its
    # creator is the tenant's owner (``%(owner)s``), the subject of both of the tenant's own
    # credentials, because the thread wall admits only a thread's creator and admin sessions.
    "m06_agents.threads": (
        "INSERT INTO m06_agents.threads (tenant_id, id, agent_id, creator_user_id, thread_key, "
        "last_seq) VALUES (%(t)s, %(u7)s, %(u5)s, %(owner)s, %(marker)s, 1)"
    ),
    "m06_agents.thread_messages": (
        "INSERT INTO m06_agents.thread_messages (tenant_id, thread_id, seq, run_id, role, text) "
        "VALUES (%(t)s, %(u7)s, 1, 'run_' || replace(%(u1)s::text, '-', ''), 'user', "
        "%(marker)s)"
    ),
    # M6's phase 3 tables (oaf-api#45), each of the planted agent and carrying the marker where it
    # has a text column. No route reaches them yet; the wall is what this layer measures.
    "m06_agents.agent_test_snapshots": (
        "INSERT INTO m06_agents.agent_test_snapshots (tenant_id, agent_id, draft_revision, "
        "definition, created_by) VALUES (%(t)s, %(u5)s, 1, "
        "jsonb_build_object('marker', %(marker)s::text), 'usr_planted')"
    ),
    "m06_agents.version_references": (
        "INSERT INTO m06_agents.version_references (tenant_id, referrer_kind, referrer_id, "
        "referrer_version, agent_id, version) VALUES (%(t)s, 'workflow', %(marker)s, 1, %(u5)s, 1)"
    ),
    "m06_agents.knowledge_sources": (
        "INSERT INTO m06_agents.knowledge_sources (tenant_id, id, agent_id, kind, name, body, "
        "created_by) VALUES (%(t)s, %(u8)s, %(u5)s, 'text', %(marker)s, %(marker)s, "
        "'usr_planted')"
    ),
    "m06_agents.knowledge_sets": (
        "INSERT INTO m06_agents.knowledge_sets (tenant_id, id, agent_id, source_digest, mode) "
        "VALUES (%(t)s, %(u9)s, %(u5)s, %(marker)s, 'indexed')"
    ),
    "m06_agents.knowledge_set_sources": (
        "INSERT INTO m06_agents.knowledge_set_sources (tenant_id, knowledge_set_id, source_id, "
        "source_name) VALUES (%(t)s, %(u9)s, %(u8)s, %(marker)s)"
    ),
    "m06_agents.knowledge_chunks": (
        "INSERT INTO m06_agents.knowledge_chunks (tenant_id, knowledge_set_id, source_id, "
        "chunk_no, text, tokens, tsv) VALUES (%(t)s, %(u9)s, %(u8)s, 0, %(marker)s, 1, "
        "to_tsvector('simple', %(marker)s))"
    ),
    "m06_agents.notes": (
        "INSERT INTO m06_agents.notes (tenant_id, agent_id, thread_id, text, run_id) "
        "VALUES (%(t)s, %(u5)s, %(u7)s, %(marker)s, 'run_' || replace(%(u1)s::text, '-', ''))"
    ),
    "m06_agents.agent_tests": (
        "INSERT INTO m06_agents.agent_tests (tenant_id, id, agent_id, name, test_case, "
        "created_by) VALUES (%(t)s, %(u6)s, %(u5)s, %(marker)s, jsonb_build_object('input', "
        "jsonb_build_object('message', %(marker)s::text), 'assertions', jsonb_build_array("
        "jsonb_build_object('type', 'contains', 'path', 'answer', 'text', 'yes'))), "
        "'usr_planted')"
    ),
    "m06_agents.agent_test_results": (
        "INSERT INTO m06_agents.agent_test_results (tenant_id, agent_id, test_id, "
        "draft_revision, run_id, passed, details) VALUES (%(t)s, %(u5)s, %(u6)s, 1, "
        "'run_' || replace(%(u1)s::text, '-', ''), true, "
        "jsonb_build_array(jsonb_build_object('index', 0, 'passed', true)))"
    ),
    "m06_agents.outbox": (
        "INSERT INTO m06_agents.outbox (tenant_id, id, type, actor_kind, actor_id, payload) "
        "VALUES (%(t)s, %(u1)s, 'agents.agent.created', 'user', 'usr_planted', "
        "jsonb_build_object('marker', %(marker)s::text))"
    ),
    # OpenAgenticFramework#55: a host grant of the planted agent, the marker in its host.
    "m06_agents.host_grants": (
        "INSERT INTO m06_agents.host_grants (tenant_id, agent_id, host, granted_by, from_run_id) "
        "VALUES (%(t)s, %(u5)s, lower(%(marker)s) || '.example.test', 'usr_' || repeat('0', 32), "
        "'run_planted')"
    ),
    # M5 (slice 2's S12, oaf-api#307). Planted with this tenant's real sealed secret as its handle
    # (``%(secret)s``), so a read or a delete that crossed the wall would reach M3's row too, and
    # with the marker in both its name and its repository, so an answer carrying either is caught.
    "m05_tools.connections": (
        "INSERT INTO m05_tools.connections (tenant_id, id, name, kind, secret_id, repository, "
        "secret_hosts, created_by) VALUES (%(t)s, %(u6)s, %(marker)s, 'github_token', "
        "%(secret)s, %(marker)s || '/repo', ARRAY['api.github.com', 'github.com'], "
        "'usr_planted')"
    ),
    # M5's phase 3 tables (oaf-api#39), planted on the connection above: an OAuth app holding the
    # tenant's real secret as its client-secret handle, a flow between the two, a package and its
    # tool version, an MCP server and its snapshot, and an event; the marker in a column of each.
    "m05_tools.oauth_apps": (
        "INSERT INTO m05_tools.oauth_apps (tenant_id, id, provider, client_id, client_secret_id, "
        "created_by) VALUES (%(t)s, %(u10)s, 'github', %(marker)s, %(secret)s, 'usr_planted')"
    ),
    "m05_tools.oauth_flows": (
        "INSERT INTO m05_tools.oauth_flows (tenant_id, id, state_hash, connection_id, "
        "oauth_app_id, pkce_verifier_id, token_endpoint, redirect_after, started_by, expires_at) "
        "VALUES (%(t)s, %(u11)s, encode(sha256(convert_to(%(marker)s, 'UTF8')), 'hex'), %(u6)s, "
        "%(u10)s, %(u12)s, 'https://example.test/token', %(marker)s, 'usr_planted', "
        "now() + interval '10 minutes')"
    ),
    "m05_tools.tenant_packages": (
        "INSERT INTO m05_tools.tenant_packages (tenant_id, id, publisher, name, version, "
        "identity_digest, manifest, archive_file_id, signature_file_ids, installed_by) "
        "VALUES (%(t)s, %(u13)s, 'acme', %(marker)s, '1.0.0', 'sha256:' || repeat('0', 64), "
        "jsonb_build_object('marker', %(marker)s::text), %(u14)s, ARRAY[%(u15)s]::uuid[], "
        "'usr_planted')"
    ),
    "m05_tools.tenant_tool_versions": (
        "INSERT INTO m05_tools.tenant_tool_versions (tenant_id, tool_id, schema_version, source, "
        "package_id, publisher, descriptor) VALUES (%(t)s, 'acme.planted', 1, 'extension', "
        "%(u13)s, 'acme', jsonb_build_object('marker', %(marker)s::text))"
    ),
    "m05_tools.mcp_servers": (
        "INSERT INTO m05_tools.mcp_servers (tenant_id, id, name, url, connection_id, created_by) "
        "VALUES (%(t)s, %(u16)s, %(marker)s, 'https://' || %(marker)s || '.example.test/', "
        "%(u6)s, 'usr_planted')"
    ),
    "m05_tools.mcp_snapshots": (
        "INSERT INTO m05_tools.mcp_snapshots (tenant_id, id, mcp_server_id, tools, tool_count) "
        "VALUES (%(t)s, %(u17)s, %(u16)s, jsonb_build_array(%(marker)s::text), 1)"
    ),
    # oaf-api#66: an OpenAPI import (its document an uploaded file's handle) and its snapshot.
    "m05_tools.openapi_imports": (
        "INSERT INTO m05_tools.openapi_imports (tenant_id, id, name, document_file_id, "
        "connection_id, operations, current_snapshot_id, created_by) "
        "VALUES (%(t)s, %(u20)s, %(marker)s, %(u21)s, %(u6)s, ARRAY[%(marker)s::text], %(u22)s, "
        "'usr_planted')"
    ),
    "m05_tools.openapi_snapshots": (
        "INSERT INTO m05_tools.openapi_snapshots (tenant_id, id, openapi_import_id, "
        "document_digest, server_url, operations, tool_count) "
        "VALUES (%(t)s, %(u22)s, %(u20)s, 'sha256:' || repeat('0', 64), "
        "'https://' || %(marker)s || '.example.test', jsonb_build_array(jsonb_build_object("
        "'tool_id', 'opi.planted', 'operation', %(marker)s::text, 'method', 'GET', "
        "'path', '/planted', 'schema_version', 1, 'effect', 'read')), 1)"
    ),
    # OpenAgenticFramework#598: a catalogue setting, and an assistant import's claim.
    "m05_tools.api_catalogue_settings": (
        "INSERT INTO m05_tools.api_catalogue_settings (tenant_id, slug, enabled, revision, "
        "changed_by) VALUES (%(t)s, 'github', false, 2, %(marker)s)"
    ),
    "m05_tools.catalogue_import_claims": (
        "INSERT INTO m05_tools.catalogue_import_claims (tenant_id, approved_action_id, slug, "
        "content_hash, created_by_run, settings_revision, document_digest, state) "
        "VALUES (%(t)s, %(marker)s, 'github', repeat('0', 64), 'run_planted', 1, "
        "'sha256:' || repeat('0', 64), 'claimed')"
    ),
    # OpenAgenticFramework#671: an assignment of the connection above, the marker as its target,
    # so a read that crossed the wall would carry it.
    "m05_tools.connection_assignments": (
        "INSERT INTO m05_tools.connection_assignments (tenant_id, connection_id, target_kind, "
        "target_id, assigned_by) VALUES (%(t)s, %(u6)s, 'agent', %(marker)s, 'usr_planted')"
    ),
    "m05_tools.outbox": (
        "INSERT INTO m05_tools.outbox (tenant_id, id, type, actor_kind, actor_id, payload) "
        "VALUES (%(t)s, %(u1)s, 'tools.connection.created', 'user', 'usr_planted', "
        "jsonb_build_object('marker', %(marker)s::text))"
    ),
    "m13_observability.outbox": (
        "INSERT INTO m13_observability.outbox (tenant_id, id, type, actor_kind, actor_id, payload)"
        " VALUES (%(t)s, %(u1)s, 'observability.alert.raised', 'user', 'usr_planted', "
        "jsonb_build_object('marker', %(marker)s::text))"
    ),
    # M13's alerts (oaf-api#37): ids only, so the marker has no column to sit in; the rows are
    # still each tenant's own, and the wall sweep reads them by tenant.
    "m13_observability.alert_rules": (
        "INSERT INTO m13_observability.alert_rules (tenant_id, id, condition, channel, target) "
        "VALUES (%(t)s, %(u1)s, 'watcher_stopped', 'email', ARRAY['admin'])"
    ),
    "m13_observability.alerts": (
        "INSERT INTO m13_observability.alerts (tenant_id, id, rule_id, condition, subject_kind, "
        "subject_id) VALUES (%(t)s, %(u2)s, %(u1)s, 'watcher_stopped', 'watcher', "
        "'trg_' || replace(%(u3)s::text, '-', ''))"
    ),
    "m13_observability.alert_events": (
        "INSERT INTO m13_observability.alert_events (tenant_id, rule_id, event_id, alert_id) "
        "VALUES (%(t)s, %(u1)s, %(u4)s, %(u2)s)"
    ),
    # M13's channels and adapter settings (oaf-api#63): the marker is the channel's address and
    # the server URL's path.
    "m13_observability.notification_channels": (
        "INSERT INTO m13_observability.notification_channels (tenant_id, id, user_id, kind, "
        "address) VALUES (%(t)s, %(u1)s, %(u2)s, 'mattermost', left(%(marker)s::text, 64))"
    ),
    "m13_observability.verification_sends": (
        "INSERT INTO m13_observability.verification_sends (tenant_id, user_id, kind, address) "
        "VALUES (%(t)s, %(u2)s, 'mattermost', left(%(marker)s::text, 64))"
    ),
    "m13_observability.mattermost_settings": (
        "INSERT INTO m13_observability.mattermost_settings (tenant_id, server_url, secret_id, "
        "configured_by) VALUES (%(t)s, 'https://chat.example/' || %(marker)s::text, "
        "'sec_' || replace(%(u3)s::text, '-', ''), %(u2)s)"
    ),
    # What notify_pending_action sent (oaf-api#63): ids and the channel only, no marker column.
    "m13_observability.notification_deliveries": (
        "INSERT INTO m13_observability.notification_deliveries (tenant_id, pending_action_id, "
        "user_id, channel) VALUES (%(t)s, %(u1)s, %(u2)s, 'email')"
    ),
    "m12_outside_doors.rate_limit_counters": (
        "INSERT INTO m12_outside_doors.rate_limit_counters (tenant_id, scope, subject_id, "
        "window_start, count) VALUES (%(t)s, 'tenant', %(u1)s, date_trunc('minute', now()), 1)"
    ),
    # M18 and M3's file keys (phase 2, oaf-api#38). One stored file with the marker in its name,
    # its event, a ``GET`` link to it issued by the owner's session, and its file key on the
    # tenant's current key version. Planted: the database-layer question is whether each wall
    # hides the row; the files reached through the real API are ``test_file_isolation``'s.
    "m18_files.files": (
        "INSERT INTO m18_files.files (id, tenant_id, owner_kind, owner_id, name, content_type, "
        "max_size, size, digest, state, stored_at, object_salt) VALUES (%(u8)s, %(t)s, 'run', "
        "'run_' || replace(%(u1)s::text, '-', ''), %(marker)s, 'text/plain', 4, 4, "
        "repeat('0', 64), 'stored', now(), '\\x00000000000000000000000000000000'::bytea)"
    ),
    "m18_files.outbox": (
        "INSERT INTO m18_files.outbox (tenant_id, file_id, type, payload) VALUES (%(t)s, "
        "%(u8)s, 'file.file.stored', jsonb_build_object('marker', %(marker)s::text))"
    ),
    "m18_files.file_links": (
        "INSERT INTO m18_files.file_links (id, tenant_id, file_id, method, max_size, "
        "issuing_credential_id, secret_hash) VALUES (%(u9)s, %(t)s, %(u8)s, 'GET', NULL, "
        "%(issuer)s, repeat('c', 64))"
    ),
    # oaf-box#16: the planted file handed to the planted run, as a person's start does.
    "m18_files.run_file_grants": (
        "INSERT INTO m18_files.run_file_grants (tenant_id, run_id, file_id) "
        "VALUES (%(t)s, %(u1)s, %(u8)s)"
    ),
    "m03_vault.file_keys": (
        "INSERT INTO m03_vault.file_keys (tenant_id, file_id, key_version, nonce, wrapped_key) "
        "SELECT %(t)s, %(u8)s, max(key_version), '\\x00'::bytea, '\\x00'::bytea "
        "FROM m03_vault.tenant_keys WHERE tenant_id = %(t)s"
    ),
    # M3's minted-token records (phase 3, oaf-api#40): one record of the planted run, keyed by
    # the marker, on the tenant's current key version.
    "m03_vault.minted_tokens": (
        "INSERT INTO m03_vault.minted_tokens (tenant_id, id, run_id, connection_id, secret_id, "
        "kind, key_version, nonce, ciphertext, issued_at, expires_at) "
        "SELECT %(t)s, %(u9)s, %(u1)s, %(marker)s, %(secret)s, 'google_oauth', max(key_version), "
        "'\\x000000000000000000000000'::bytea, '\\x000000000000000000000000000000000000'::bytea, "
        "now(), now() + interval '30 minutes' FROM m03_vault.tenant_keys WHERE tenant_id = %(t)s"
    ),
    # And run end's mark for that run (oaf-api#461 round 1).
    "m03_vault.minting_closed": (
        "INSERT INTO m03_vault.minting_closed (tenant_id, run_id, closed_at) "
        "VALUES (%(t)s, %(u1)s, now())"
    ),
    # M15 (oaf-api#52): a conversation of a planted user and run, one turn and one change of it,
    # the user's onboarding profile, and an event; the marker in a column of each. The run id is
    # derived from the tenant's ``u18`` so each tenant's conversation has its own.
    "m15_assistant.conversations": (
        "INSERT INTO m15_assistant.conversations (tenant_id, id, user_id, mode, target_id, "
        "run_id) VALUES (%(t)s, %(u18)s, 'usr_' || replace(%(u19)s::text, '-', ''), "
        "'explain', %(marker)s, 'run_' || replace(%(u18)s::text, '-', ''))"
    ),
    "m15_assistant.turns": (
        "INSERT INTO m15_assistant.turns (tenant_id, conversation_id, seq, run_id, message) "
        "VALUES (%(t)s, %(u18)s, 1, 'run_' || replace(%(u18)s::text, '-', ''), "
        "jsonb_build_object('role', 'assistant', 'parts', jsonb_build_array("
        "jsonb_build_object('type', 'text', 'text', %(marker)s::text))))"
    ),
    "m15_assistant.changes": (
        "INSERT INTO m15_assistant.changes (tenant_id, conversation_id, request_id, "
        "operation_id, target_kind, target_id, revision_after) VALUES (%(t)s, %(u18)s, "
        "%(marker)s, 'createAgent', 'agent', %(marker)s, 1)"
    ),
    "m15_assistant.onboarding_profiles": (
        "INSERT INTO m15_assistant.onboarding_profiles (tenant_id, user_id, goals) VALUES "
        "(%(t)s, 'usr_' || replace(%(u19)s::text, '-', ''), %(marker)s)"
    ),
    # OpenAgenticFramework#572: the workspace's assistant settings, one row per tenant.
    "m15_assistant.workspace_settings": (
        "INSERT INTO m15_assistant.workspace_settings "
        "(tenant_id, act_without_asking, changed_by, changed_at) "
        "VALUES (%(t)s, true, 'usr_' || replace(%(u19)s::text, '-', ''), now())"
    ),
    "m15_assistant.outbox": (
        "INSERT INTO m15_assistant.outbox (tenant_id, id, type, actor_kind, actor_id, payload) "
        "VALUES (%(t)s, %(u1)s, 'assistant.conversation.started', 'user', 'usr_planted', "
        "jsonb_build_object('marker', %(marker)s::text))"
    ),
    # M8 (oaf-api#57): one row in each of section 1's tenant tables, of one planted workflow,
    # with the marker in a column of each. ``workflows`` first: the others name it by key.
    "m08_workflows.workflows": (
        "INSERT INTO m08_workflows.workflows (tenant_id, id, name, created_by) "
        "VALUES (%(t)s, %(u23)s, %(marker)s, 'usr_planted')"
    ),
    "m08_workflows.workflow_versions": (
        "INSERT INTO m08_workflows.workflow_versions (tenant_id, workflow_id, version, frozen, "
        "published_by) VALUES (%(t)s, %(u23)s, 1, "
        "jsonb_build_object('marker', %(marker)s::text), 'usr_planted')"
    ),
    "m08_workflows.edit_locks": (
        "INSERT INTO m08_workflows.edit_locks (tenant_id, workflow_id, holder_user_id) "
        "VALUES (%(t)s, %(u23)s, 'usr_planted')"
    ),
    "m08_workflows.version_references": (
        "INSERT INTO m08_workflows.version_references (tenant_id, referrer_kind, referrer_id, "
        "referrer_version, workflow_id, version) VALUES (%(t)s, 'workflow', %(marker)s, 1, "
        "%(u23)s, 1)"
    ),
    "m08_workflows.workflow_test_snapshots": (
        "INSERT INTO m08_workflows.workflow_test_snapshots (tenant_id, id, workflow_id, "
        "draft_revision, frozen, created_by) VALUES (%(t)s, %(u25)s, %(u23)s, 1, "
        "jsonb_build_object('marker', %(marker)s::text), 'usr_planted')"
    ),
    "m08_workflows.pinned_samples": (
        "INSERT INTO m08_workflows.pinned_samples (tenant_id, id, workflow_id, node_id, "
        "source_run_id, item_count, items, created_by, source_run_scope) VALUES (%(t)s, %(u26)s, "
        "%(u23)s, 'keep', 'run_' || replace(%(u1)s::text, '-', ''), 1, "
        "jsonb_build_array(jsonb_build_object('marker', %(marker)s::text)), 'usr_planted', "
        "jsonb_build_object('id', 'run_planted', 'started_at', '2026-11-19T12:00:00Z'))"
    ),
    "m08_workflows.workflow_tests": (
        "INSERT INTO m08_workflows.workflow_tests (tenant_id, id, workflow_id, name, test_case, "
        "created_by) VALUES (%(t)s, %(u24)s, %(u23)s, %(marker)s, "
        "'{\"input\": {}, \"assertions\": []}'::jsonb, 'usr_planted')"
    ),
    "m08_workflows.draft_edits": (
        "INSERT INTO m08_workflows.draft_edits (tenant_id, workflow_id, revision_before, "
        "revision_after, changed, before, actor_id) VALUES (%(t)s, %(u23)s, 1, 2, "
        "ARRAY['description'], jsonb_build_object('description', %(marker)s::text), "
        "'usr_planted')"
    ),
    "m08_workflows.workflow_test_results": (
        "INSERT INTO m08_workflows.workflow_test_results (tenant_id, workflow_id, test_id, "
        "test_snapshot_id, run_id, passed, failures, draft_revision, test_case, completed_at) "
        "VALUES (%(t)s, %(u23)s, %(u24)s, %(u25)s, 'run_' || replace(%(u1)s::text, '-', ''), "
        "true, jsonb_build_array(%(marker)s::text), 1, "
        '\'{"input": {}, "assertions": []}\'::jsonb, now())'
    ),
    "m08_workflows.workflow_test_runs": (
        "INSERT INTO m08_workflows.workflow_test_runs (tenant_id, workflow_id, test_snapshot_id, "
        "run_id, tested_digest, started_by_operation, outcome, finished_at) VALUES (%(t)s, "
        "%(u23)s, %(u25)s, %(marker)s, repeat('a', 64), 'startWorkflowTestRun', 'passed', now())"
    ),
    "m08_workflows.outbox": (
        "INSERT INTO m08_workflows.outbox (tenant_id, id, type, actor_kind, actor_id, payload) "
        "VALUES (%(t)s, %(u27)s, 'workflows.workflow.created', 'user', 'usr_planted', "
        "jsonb_build_object('marker', %(marker)s::text))"
    ),
    "oaf.oaf_internal_idempotency": (
        "INSERT INTO oaf.oaf_internal_idempotency (tenant_id, service, operation, key, actor_id, "
        "request_hash, response_json) VALUES (%(t)s, 'oaf-runner', 'record_usage', %(marker)s, "
        "'usr_planted', repeat('a', 64), jsonb_build_object('marker', %(marker)s::text))"
    ),
}


@dataclass
class Tenant:
    """One tenant's seeded world, and every value of it that must never reach the other."""

    label: str
    tenant_id: str
    uuid: uuid.UUID
    owner_email: str
    session: TenantContext
    api_key: TenantContext
    marker: str
    secret_name: str
    # The planted agent of this tenant, as the API names it (``agt_`` + hex). Its own field as
    # well as a member of ``ids``: the generic substitution only ever reaches ``ids[0]``, so the
    # per-operation test for ``getAgent`` needs the real agent id by name.
    agent_id: str = ""
    # The planted connection of this tenant (``conn_`` + hex), for ``getConnection``'s own test,
    # for the reason ``agent_id`` is its own field.
    connection_id: str = ""
    # The planted thread of this tenant (``thr_`` + hex), for ``listThreadMessages``' own test.
    thread_id: str = ""
    # The planted run of this tenant (``run_`` + hex; ``m01_identity.run_scopes`` holds its
    # scope), and a live run credential for it, minted by M1's own A13 as a claim would mint it.
    run_id: str = ""
    run: TenantContext | None = None
    # Not in the generated ``__repr__``. pytest prints the value of every fixture a failing test
    # requested, in the header above the traceback, and ``world`` holds both tenants — so without
    # this, any failure anywhere in the suite prints two bearers and a secret. That is not
    # hypothetical: an earlier failure in this suite printed the planted secret value (rules 6).
    session_bearer: str = field(repr=False, default="")
    api_key_bearer: str = field(repr=False, default="")
    secret_value: str = field(repr=False, default="")
    run_bearer: str = field(repr=False, default="")
    ids: tuple[str, ...] = field(default_factory=tuple)

    @property
    def planted_values(self) -> dict[str, str]:
        """What a response to the other tenant must never carry, by **label**, not by value.

        Keyed by label because one of these is a secret value and a failure must name which value
        matched without printing it. ``assert leaks == []`` prints whatever is in ``leaks``, and
        pytest's own introspection prints the operands of a comparison it evaluates, so the value
        must never be in either (rules 6: no secret value is logged, returned, or put in an error).
        Callers scan with ``Reply.carries``, which returns labels.

        The credential values are deliberately **not** here. A bearer is sent *to* the API by its
        own owner, so scanning a response for one would flag the echo of a caller's own credential
        rather than a leak — and a bearer value is never compared against a response body at all.
        """
        labelled = {
            "tenant id": self.tenant_id,
            "tenant uuid": str(self.uuid),
            "row marker": self.marker,
            "secret value": self.secret_value,
            "secret name": self.secret_name,
        }
        for index, value in enumerate(self.ids):
            labelled[f"id {index}"] = value
        return labelled


@dataclass
class World:
    """Both tenants, the database they live in, and which tables really hold their rows."""

    install: Install
    database: str
    observability: RealObservabilityHarness
    vault: RealVaultHarness
    su: psycopg.Connection
    a: Tenant
    b: Tenant
    planted_in: frozenset[str]

    def other(self, tenant: Tenant) -> Tenant:
        return self.b if tenant is self.a else self.a


async def _seed(
    obs: RealObservabilityHarness, vault: RealVaultHarness, label: str, third: uuid.UUID
) -> Tenant:
    """One tenant, seeded through the real modules and then planted in the rest of the tables."""
    marker = f"planted-{label}-{uuid.uuid4().hex[:12]}"
    owner_email = f"owner-{label}-{uuid.uuid4().hex[:8]}@example.test"
    await obs.m01.member(owner_email, label, "owner")
    tenant_id = obs.m01.tenant(label)
    tenant_uuid = to_uuid(tenant_id, "ten")

    session_value = (await obs.m01.login(owner_email, label)).access_token
    session = await obs.m01.resolve_bearer(session_value)
    obs.remember(session, label)
    key, key_value = await obs.m01.create_api_key(
        session, "admin", obs.m01.now() + timedelta(days=1)
    )
    api_key = await obs.m01.resolve_bearer(key_value)

    # M2's own row. The M1 harness registers a tenant in the authority schema's ``tenant_links``;
    # the table the manifest walls is M2's, so the suite needs a row there too. Planted rather
    # than created through M2, whose service is oaf-api#123's.
    obs.su.execute(
        "INSERT INTO m02_tenancy.tenants (id, name, kind, default_language, state) "
        "VALUES (%s, %s, 'standard', 'en', 'active')",
        (tenant_uuid, f"{marker}-tenant"),
    )

    # M1's invitation through the real module: the invitation row, its audit entry and the queued
    # email in one call.
    await obs.invite(session, f"invited-{marker}@example.test")

    # M3: a real tenant key and a real secret whose value is this tenant's plant. The vault seals
    # it, so ``m03_vault.secrets`` holds ciphertext — a leak of the row and a leak of the value are
    # different failures and this suite looks for both.
    lifecycle = await vault.lifecycle_row(op="create", target=tenant_id, by="setup")
    await vault.vault.create_tenant_key_for(None, lifecycle)
    secret_name = f"secret-{marker}"
    secret_value = f"sk-{marker}"
    created = await vault.real.create_secret(
        await vault.context(tenant_id, "session", "owner"),
        secret_name,
        SecretValue(kind="api_key", fields={"api_key": SecretStr(secret_value)}),
    )

    fresh = {f"u{n}": uuid.uuid4() for n in range(1, 28)}
    issuer = obs.su.execute(
        "SELECT credential_id FROM oaf.credentials WHERE hash = %s",
        (session.credential_hash.get_secret_value(),),
    ).fetchone()
    assert issuer is not None
    params = {
        "t": tenant_uuid,
        "marker": marker,
        "other": third,
        "secret": to_uuid(created.id, "sec"),
        "owner": session.actor.id,
        "issuer": issuer[0],
        **fresh,
    }
    for statement in PLANTS.values():
        obs.su.execute(statement, params)

    # The run credential, through A13 (``oaf.mint_run_credential``) over the scope planted above:
    # the bearer a claim hands a box, resolved by M1's real resolver.
    minted = obs.su.execute(
        "SELECT oaf.mint_run_credential(%s, now() + interval '1 hour')", (fresh["u1"],)
    ).fetchone()
    assert minted is not None
    run_bearer = str(minted[0])
    run = await obs.m01.resolve_bearer(SecretStr(run_bearer))

    return Tenant(
        label=label,
        tenant_id=tenant_id,
        uuid=tenant_uuid,
        owner_email=owner_email,
        session=session,
        session_bearer=session_value.get_secret_value(),
        api_key=api_key,
        api_key_bearer=key_value.get_secret_value(),
        marker=marker,
        secret_name=secret_name,
        secret_value=secret_value,
        agent_id=from_uuid(fresh["u5"], "agt"),
        connection_id=from_uuid(fresh["u6"], "conn"),
        thread_id=from_uuid(fresh["u7"], "thr"),
        run_id=from_uuid(fresh["u1"], "run"),
        run=run,
        run_bearer=run_bearer,
        ids=(
            tenant_id,
            key.api_key_id,
            created.id,
            from_uuid(fresh["u5"], "agt"),
            from_uuid(fresh["u6"], "conn"),
        ),
    )


def _measure(su: psycopg.Connection, tenant: Tenant) -> frozenset[str]:
    """Which tenant tables really hold a row of this tenant, read with the wall bypassed.

    The inventory this suite asserts against. Counting rows as the cluster administrator answers
    "is there anything here to hide"; every other read in the suite answers "does the wall hide
    it". Conflating the two is how an isolation suite reports a clean pass over an empty database.
    """
    found: set[str] = set()
    for qualified, column in tenant_tables().items():
        row = su.execute(
            f"SELECT count(*) FROM {qualified} WHERE {column} = %s",  # noqa: S608
            (tenant.uuid,),
        ).fetchone()
        assert row is not None
        if row[0] > 0:
            found.add(qualified)
    return frozenset(found)


@pytest.fixture
async def world(install: Install, fresh_db: str, tmp_path: Path) -> AsyncIterator[World]:
    obs = RealObservabilityHarness(install, fresh_db)
    await obs.start()
    vault = RealVaultHarness(install, fresh_db, tmp_path / "master-keys")
    await vault.start()
    try:
        third = uuid.uuid4()
        a = await _seed(obs, vault, "a", third)
        b = await _seed(obs, vault, "b", third)
        in_a, in_b = _measure(obs.su, a), _measure(obs.su, b)
        # Asymmetry is a setup fault rather than a finding: every assertion in the suite is
        # mirrored, so one tenant seeded differently from the other makes half of them vacuous in
        # a way no single test would name. Whether every table was seeded *at all* is deliberately
        # NOT asserted here — that is
        # ``test_db_layer.test_the_seeding_really_planted_rows_in_every_table_the_sweep_reads``,
        # and asserting it in the fixture would make that test unable to fail while erroring every
        # unrelated test in the suite at once.
        assert in_a == in_b, (
            "the two tenants are seeded by the same code and must hold rows in the same tables; "
            f"only in a: {sorted(in_a - in_b)}, only in b: {sorted(in_b - in_a)}"
        )
        yield World(
            install=install,
            database=fresh_db,
            observability=obs,
            vault=vault,
            su=obs.su,
            a=a,
            b=b,
            planted_in=in_a,
        )
    finally:
        await vault.close()
        await obs.close()
