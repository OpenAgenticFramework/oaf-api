# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The ADR 0014 database-layer check: the same reads with no API filter in front of them.

Every read here is direct SQL under a tenant's own ``scoped_transaction``, against every tenant
table the manifest pins — the layer below every route, where a filter missing from a handler
cannot hide a wall missing from the database.

**Two defences, and the suite says which one holds each table.** Thirty-six of the
forty-three are readable by the application login and walled by their policy (M18's ``file_links``
on every column but its issuer and secret hash, which only M18's link-lookup definer reads); six of
the remaining seven are each module's ``outbox``, which only that module's reader definer may read
(rules 9, R38), and the seventh is M13's ``alert_events``, the event worker's per-event key, which
the API process never reads (oaf-api#37). All seven are shut by a grant. Counting zero rows
through a door that is bolted proves nothing about the wall behind it, and a table that moves
between the two sets changes which assertion protects it.
So the split is checked in and asserted, and each half gets the assertion that fits it.

**Every credential a tenant's code holds.** The leak sweep runs under the owner's session, an API
key and a run credential minted by A13 for one of the tenant's runs (oaf-api#38), each resolved
by M1's real resolver: a wall that admitted a run credential more widely than a session would
leak only to the run.
"""

import psycopg
import pytest
from oaf_kernel.db import scoped_transaction
from oaf_kernel.pagination import PageParams
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError

from tests.isolation.conftest import Tenant, World, tenant_tables

# The tenant tables the application login may read at all.
READABLE_BY_THE_APP = frozenset(
    {
        "m01_identity.api_keys",
        "m01_identity.invitations",
        "m01_identity.resources",
        "m01_identity.run_scopes",
        "m01_identity.shares",
        "m01_identity.team_members",
        "m01_identity.teams",
        "m01_identity.tenant_auth_policy",
        "m02_tenancy.delegations",
        "m02_tenancy.exports",
        "m02_tenancy.support_grants",
        "m02_tenancy.tenants",
        "m03_vault.file_keys",
        "m03_vault.minted_tokens",
        "m03_vault.minting_closed",
        "m03_vault.secret_access_log",
        "m03_vault.secrets",
        "m03_vault.tenant_key_state",
        "m03_vault.tenant_keys",
        "m04_providers.model_defaults",
        "m04_providers.models",
        "m04_providers.providers",
        "m04_providers.spend_limit_notices",
        "m04_providers.spend_limits",
        "m04_providers.usage_records",
        "m05_tools.connections",
        # oaf-api#44: registration, refresh and the catalogue read these three.
        "m05_tools.mcp_servers",
        "m05_tools.mcp_snapshots",
        # oaf-api#66: an OpenAPI import and its snapshots.
        "m05_tools.openapi_imports",
        "m05_tools.openapi_snapshots",
        # OpenAgenticFramework#598: the workspace's catalogue settings and import claims.
        "m05_tools.api_catalogue_settings",
        "m05_tools.catalogue_import_claims",
        # OpenAgenticFramework#671: the assignments a run's use is checked against.
        "m05_tools.connection_assignments",
        "m05_tools.tenant_tool_versions",
        # oaf-api#43: the tenant's OAuth apps (the admin routes, and the refresh job's read).
        "m05_tools.oauth_apps",
        # oaf-api#47 slice 2: test snapshots, frozen and read back.
        "m06_agents.agent_test_snapshots",
        # oaf-api#51: the test routes and publish's check read both.
        "m06_agents.agent_tests",
        "m06_agents.agent_test_results",
        "m06_agents.agent_versions",
        "m06_agents.agents",
        "m06_agents.edit_locks",
        # OpenAgenticFramework#55: an agent's host grants, added, listed and revoked.
        "m06_agents.host_grants",
        # oaf-api#47 slice 2 reads a set's status and token count (column grants); oaf-api#49
        # adds knowledge sources, sets, the sources a set was built from, and chunks.
        "m06_agents.knowledge_chunks",
        "m06_agents.knowledge_set_sources",
        "m06_agents.knowledge_sets",
        "m06_agents.knowledge_sources",
        # oaf-api#50: memory saves, lists and deletes an agent's notes.
        "m06_agents.notes",
        "m06_agents.thread_messages",
        # oaf-api#47: add_references, release_references and deleteAgent's referrer check.
        "m06_agents.version_references",
        "m06_agents.threads",
        # oaf-api#52: M15's four the service reads; its outbox is insert-only, by column.
        "m15_assistant.changes",
        "m15_assistant.conversations",
        "m15_assistant.onboarding_profiles",
        "m15_assistant.turns",
        # OpenAgenticFramework#572: the settings the banner and the definition read.
        "m15_assistant.workspace_settings",
        # oaf-api#57: M8's draft side reads and writes these four.
        "m08_workflows.edit_locks",
        # oaf-api#59: pinned samples (pin, list, unpin, and preview and check by sample).
        "m08_workflows.pinned_samples",
        "m08_workflows.version_references",
        "m08_workflows.workflow_versions",
        "m08_workflows.workflows",
        # oaf-api#60: test snapshots frozen and read back, the test routes, and the pending
        # outcome rows publish's check and the results list read.
        "m08_workflows.workflow_test_snapshots",
        "m08_workflows.workflow_tests",
        "m08_workflows.workflow_test_results",
        # oaf-api#53: each draft write keeps what it replaced; undo reads it back.
        "m08_workflows.draft_edits",
        # OpenAgenticFramework#628: test runs, written at start and read by publish's step 10b
        # and ``Workflow.last_test``.
        "m08_workflows.workflow_test_runs",
        "m12_outside_doors.rate_limit_counters",
        # Phase 2 (oaf-api#38): M18's files and links (the links by column grants), M3's keys.
        "m18_files.file_links",
        "m18_files.files",
        # oaf-box#16: the files a person's start handed to a run, read under the run's credential.
        "m18_files.run_file_grants",
        "m13_observability.audit_entries",
        # oaf-api#37: alert rules (the admin routes) and alerts (listAlerts), behind the wall that
        # refuses a delegation and a file_link. Their third table, ``alert_events``, is the event
        # worker's alone and is held by the grant, with the outboxes.
        "m13_observability.alert_rules",
        "m13_observability.alerts",
        # oaf-api#63: a member's channels, the codes the hourly limits count, and the tenant's
        # Mattermost adapter, behind the wall that refuses a delegation, a job and a file_link.
        "m13_observability.notification_channels",
        "m13_observability.verification_sends",
        "m13_observability.mattermost_settings",
        # oaf-api#63 slice 2: what notify_pending_action sent, behind the same wall.
        "m13_observability.notification_deliveries",
        "oaf.oaf_internal_idempotency",
    }
)


def test_the_wall_column_of_every_tenant_table_is_read_from_its_pinned_policy() -> None:
    """The sweep's own instrument: 84 tables, and the one walled on a column of another name.

    Phase 1's 36 and, since oaf-api#38, the four phase 2 tables whose module lands in this tree:
    M18's ``files``, ``file_links`` and ``outbox``, and M3's ``file_keys``; since oaf-api#37, M13's
    ``alert_rules``, ``alerts`` and ``alert_events``; since oaf-api#39, M5's seven phase 3 tenant
    tables; since oaf-api#45, M6's ten phase 3 tables; since oaf-api#52, M15's five; since
    oaf-api#40, M3's ``minted_tokens`` and ``minting_closed``, shipped ahead of
    phase 3; since oaf-api#66, M5's ``openapi_imports`` and ``openapi_snapshots``, ahead of phase 4;
    since oaf-api#63, M13's ``notification_channels``, ``verification_sends`` and
    ``mattermost_settings``, and its second slice ``notification_deliveries``; since oaf-api#53,
    M8's ``draft_edits``; since OpenAgenticFramework#572, M15's ``workspace_settings``; since
    OpenAgenticFramework#598, M5's ``api_catalogue_settings`` and ``catalogue_import_claims``;
    since OpenAgenticFramework#628, M8's ``workflow_test_runs``; since OpenAgenticFramework#671,
    M5's ``connection_assignments``; since OpenAgenticFramework#55, M6's ``host_grants``.

    ``tenant_tables`` raises on a policy it cannot read, so this fails loudly the day a table is
    walled some other way rather than leaving that table out of the sweep.
    """
    walls = tenant_tables()
    assert len(walls) == 90, sorted(walls)
    assert {
        "m18_files.files",
        "m18_files.file_links",
        "m18_files.outbox",
        "m03_vault.file_keys",
        "m03_vault.minted_tokens",
        "m03_vault.minting_closed",
        "m13_observability.alert_rules",
        "m13_observability.alerts",
        "m13_observability.alert_events",
    } <= set(walls)
    assert walls["m02_tenancy.tenants"] == "id"
    assert {t for t, c in walls.items() if c == "tenant_id"} == set(walls) - {"m02_tenancy.tenants"}


def test_each_tenant_table_is_held_by_the_defence_this_suite_asserts_over(
    superuser: psycopg.Connection,
) -> None:
    """Which of the two defences holds each table, measured against the database.

    The split decides which assertion each table gets below, so it is read from the live grants
    rather than assumed. A table that gains or loses the application login's ``SELECT`` fails
    here, naming itself, before it can slip into the half that is not asserted. Any column
    counts: a ``SELECT count(*)`` needs ``SELECT`` on one column only, so a table readable by
    column grants (M18's ``file_links``) is in the half whose wall must hold.
    """
    readable = {
        qualified
        for qualified in tenant_tables()
        if superuser.execute(
            "SELECT has_any_column_privilege('oaf_app', %s, 'SELECT')", (qualified,)
        ).fetchone()[0]
    }
    assert readable == READABLE_BY_THE_APP, (
        f"newly readable by oaf_app: {sorted(readable - READABLE_BY_THE_APP)}; "
        f"no longer readable: {sorted(READABLE_BY_THE_APP - readable)}"
    )


def test_the_seeding_really_planted_rows_in_every_table_the_sweep_reads(world: World) -> None:
    """An isolation test that sees nothing cannot be told from one that cannot see.

    Every tenant table of the manifest, with no exceptions list: a table nobody seeded passes
    every assertion below by having nothing to hide, and a checked-in list of "the tables we do
    seed" would hide exactly that while looking deliberate. Measured with the wall bypassed, so
    this is a statement about the data and not about RLS.
    """
    assert world.planted_in == set(tenant_tables()), (
        f"holding no rows: {sorted(set(tenant_tables()) - world.planted_in)}"
    )


@pytest.mark.parametrize("credential", ["session", "api_key", "run"])
@pytest.mark.parametrize("reader", ["a", "b"])
async def test_no_manifest_tenant_table_shows_the_other_tenants_rows(
    world: World, reader: str, credential: str
) -> None:
    """ADR 0014's database-layer check, over every tenant table the application login can read,
    under each credential a tenant holds."""
    me: Tenant = getattr(world, reader)
    them = world.other(me)
    ctx = getattr(me, credential)
    assert ctx is not None and ctx.credential == credential
    leaked: list[str] = []
    async with scoped_transaction(world.observability.engine, ctx) as conn:
        for qualified, column in sorted(tenant_tables().items()):
            if qualified not in READABLE_BY_THE_APP:
                continue
            seen = (
                await conn.execute(
                    text(f"SELECT count(*) FROM {qualified} WHERE {column} = :t"),  # noqa: S608
                    {"t": them.uuid},
                )
            ).scalar_one()
            if seen:
                leaked.append(f"{qualified}: {seen} row(s) of {them.label}")
    assert leaked == []


# The readable tables whose wall would show a credential none of its own tenant's seeded rows.
# Measured: none today, for any of the three (the seeded thread is the owner's, whom both the
# session and the key act for, and the run's own scope is planted). Pinned rather than assumed, so a
# wall that stops admitting a kind fails here by name instead of turning that kind's sweep vacuous.
BLIND_BY_DESIGN: dict[str, frozenset[str]] = {
    "session": frozenset(),
    "api_key": frozenset(),
    "run": frozenset(),
}


@pytest.mark.parametrize("credential", ["session", "api_key", "run"])
@pytest.mark.parametrize("reader", ["a", "b"])
async def test_each_tenant_does_see_its_own_rows_under_its_own_scope(
    world: World, reader: str, credential: str
) -> None:
    """The control for the test above: the same query, the same column, the reader's own tenant,
    under the same credential.

    Without it, a query that selects nothing — a wall column read wrongly, a table emptied by a
    seeding change, a credential the database no longer admits — reads exactly like a wall doing
    its job.
    """
    me: Tenant = getattr(world, reader)
    ctx = getattr(me, credential)
    assert ctx is not None
    blind: list[str] = []
    async with scoped_transaction(world.observability.engine, ctx) as conn:
        for qualified, column in sorted(tenant_tables().items()):
            if qualified not in READABLE_BY_THE_APP:
                continue
            seen = (
                await conn.execute(
                    text(f"SELECT count(*) FROM {qualified} WHERE {column} = :t"),  # noqa: S608
                    {"t": me.uuid},
                )
            ).scalar_one()
            if not seen:
                blind.append(qualified)
    assert set(blind) == BLIND_BY_DESIGN[credential], (
        f"seeded for {me.label} but invisible to its {credential}: {blind}"
    )


@pytest.mark.parametrize(
    "outbox",
    sorted(set(tenant_tables()) - READABLE_BY_THE_APP),
)
async def test_an_outbox_is_refused_to_the_application_login_outright(
    world: World, outbox: str
) -> None:
    """The other defence, asserted as a refusal rather than as an empty count.

    Each module's outbox is read only through its reader definer, under the role that owns it. A
    tenant's own transaction may not read the table at all, so the statement fails — and that
    failure is the assertion. Counting zero rows here would pass even if the wall were dropped.
    """
    async with scoped_transaction(world.observability.engine, world.a.session) as conn:
        with pytest.raises(ProgrammingError) as refused:
            await conn.execute(text(f"SELECT count(*) FROM {outbox}"))  # noqa: S608
    assert isinstance(refused.value.orig, psycopg.errors.InsufficientPrivilege)


@pytest.mark.parametrize("reader", ["a", "b"])
@pytest.mark.parametrize(
    "outbox",
    sorted(set(tenant_tables()) - READABLE_BY_THE_APP),
)
async def test_an_outboxs_own_policy_also_holds_once_the_grant_is_opened(
    world: World, outbox: str, reader: str
) -> None:
    """The wall behind the bolted door, measured by unbolting it.

    The test above asserts the grant refuses the application login, which is the defence in
    production — but it would keep passing if the outbox's policy became permissive, because the
    refusal happens first. So these tables get the behavioural check too: ``SELECT`` is
    granted to ``oaf_app`` for this one database, which this test owns alone, and the same read
    the readable tables get is then run. Two defences, each measured on its own.
    """
    me: Tenant = getattr(world, reader)
    them = world.other(me)
    column = tenant_tables()[outbox]
    world.su.execute(f"GRANT SELECT ON {outbox} TO oaf_app")  # noqa: S608
    async with scoped_transaction(world.observability.engine, me.session) as conn:
        mine = (
            await conn.execute(
                text(f"SELECT count(*) FROM {outbox} WHERE {column} = :t"),  # noqa: S608
                {"t": me.uuid},
            )
        ).scalar_one()
        theirs = (
            await conn.execute(
                text(f"SELECT count(*) FROM {outbox} WHERE {column} = :t"),  # noqa: S608
                {"t": them.uuid},
            )
        ).scalar_one()
    assert theirs == 0, (
        f"{outbox}: {theirs} row(s) of {them.label} visible to {me.label} with the grant opened"
    )
    # The control: with the grant open the reader does see its own rows, so the zero above is the
    # policy holding and not the grant still being shut or the table being empty.
    assert mine > 0, (
        f"{outbox}: {me.label} sees none of its own rows either, so the zero proves nothing"
    )


@pytest.mark.parametrize("reader", ["a", "b"])
async def test_a_tenant_cannot_read_the_others_secret_row(world: World, reader: str) -> None:
    """M3's own table, named rather than swept: the row, and whose tenant it says it belongs to."""
    me: Tenant = getattr(world, reader)
    them = world.other(me)
    async with scoped_transaction(world.observability.engine, me.session) as conn:
        rows = (
            await conn.execute(text("SELECT tenant_id, name FROM m03_vault.secrets ORDER BY name"))
        ).all()
    assert [r.name for r in rows] == [me.secret_name]
    assert {r.tenant_id for r in rows} == {me.uuid}
    assert them.secret_name not in {r.name for r in rows}


@pytest.mark.parametrize("reader", ["a", "b"])
async def test_a_tenant_cannot_list_the_others_secret_through_the_vault(
    world: World, reader: str
) -> None:
    """The real vault, not the table: what it lists for one tenant is that tenant's alone."""
    me: Tenant = getattr(world, reader)
    them = world.other(me)
    ctx = await world.vault.context(me.tenant_id, "session", "owner")
    listed = (await world.vault.real.list_secrets(ctx, PageParams())).items
    assert [s.name for s in listed] == [me.secret_name]
    assert them.secret_name not in [s.name for s in listed]


async def test_the_authentication_login_reads_no_tenant_table_but_m2s_tenants(
    superuser: psycopg.Connection,
) -> None:
    """ADR 0014's ``oaf-auth`` row, at the grant layer.

    ``oaf-auth`` runs no M3 code and holds no tenant data of its own (rules 7). Its login can read
    exactly one tenant table — M2's ``tenants``, which it needs to admit a credential — and the
    wall holds that one. A grant added to this login is a change to the blast radius of the
    process that is reachable without a credential, so it fails here.
    """
    readable = {
        qualified
        for qualified in tenant_tables()
        if superuser.execute(
            "SELECT has_table_privilege('oaf_auth', %s, 'SELECT')", (qualified,)
        ).fetchone()[0]
    }
    assert readable == {"m02_tenancy.tenants"}, sorted(readable)
