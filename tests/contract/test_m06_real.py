# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M06AgentsSuite`` and ``EditLockStoreSuite`` against the real M6 (oaf-api#47).

**``BUILT``** lists the suite names this task's first slice builds: the lifecycle (publish, read
only, stop, copy), delete while referenced, and the edit lock (lease, second editor, admin
takeover). ``tests/contract/conftest.py`` deselects every other name by name, and nothing is
skipped. The second slice adds child agents, test snapshots and the approval view. The names still
to turn on, and the ticket each waits for, are in the pull request body: tests and overrides,
the meta assistant's approved actions, memory and knowledge (oaf-api#49, #50, #51, #53), tool
catalogue versions, and the HTTP ETag name.

The harness is ``tests/m06/harness.py``'s ``RealAgentsHarness`` (real M6, M1 and M13 on a migrated
database; M4 and M5 connections stubbed, for the reasons that file gives) with the suite's steps
over the service. Users are labels mapped to real M1 users, the same one every time.
"""

import asyncio
from collections.abc import AsyncIterator
from types import SimpleNamespace
from typing import Any

import httpx2 as httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m04_providers import ModelDefaults, ModelRef
from oaf_kernel.contracts.m06_agents import AgentVersionRef, PlatformRelease
from oaf_kernel.contracts.m07_engines import EngineDescriptor
from oaf_kernel.contracts.m09_orchestrator import DefinitionRef, StartRunRequest
from oaf_kernel.contracts.m11_triggers import TriggerTarget
from oaf_kernel.editlock import LockState
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.providers.types import ModelCapabilities
from oaf_kernel.testformat import Contains, TestCase
from oaf_kernel.testing.editlock import KEY, EditLockStoreSuite
from oaf_kernel.testing.harness import Role
from oaf_kernel.testing.m06_agents import AgentState, M06AgentsSuite, Outcome

from oaf_api.m06_agents.locks import PostgresLockStore
from oaf_api.m06_agents.routes import agents_router
from oaf_api.m06_agents.types import (
    AgentDraftChange,
    AgentModelChoice,
    CreateAgentTestFromRunRequest,
    CreateAgentTestRequest,
    EngineChoice,
    RunAgentTestsRequest,
    StartAgentTestRunRequest,
)
from tests.dbsupport import Install
from tests.m06.harness import MINIMAL, RealAgentsHarness

BUILT = frozenset(
    {
        # A trigger firing's job reads only its trigger's pinned version (oaf-kernel#218,
        # oaf-api#513).
        "test_firing_job_reads_only_its_triggers_pinned_version",
        # M06AgentsSuite: the lifecycle.
        "test_publish_creates_new_immutable_version",
        # OpenAgenticFramework#597: changing a published agent (the read-only name was
        # withdrawn). The draft-write and test-write names need the knowledge and test
        # steps this harness does not build yet.
        "test_publish_while_published_makes_the_next_version_and_moves_triggers",
        "test_rollback_makes_an_earlier_version_live",
        "test_rollback_refused_on_a_stopped_agent_or_a_missing_version",
        "test_overlapping_publishes_end_with_triggers_on_the_newest_version",
        "test_first_published_at_survives_stop",
        "test_stop_returns_to_draft_and_keeps_versions",
        "test_stop_turns_off_current_published",
        "test_copy_leaves_original_published_untouched",
        # Delete while referenced.
        "test_delete_refused_while_published_version_referenced",
        "test_delete_refusal_names_referrers",
        # The edit lock.
        "test_edit_needs_lock_and_matching_revision",
        "test_second_editor_gets_locked_error",
        "test_admin_takeover_moves_lock",
        "test_agent_errors_have_en_and_es",
        # Slice 2: child agents, test snapshots and the approval view.
        "test_publish_refused_when_child_agent_not_published",
        "test_child_pinned_by_a_published_parent_cannot_be_deleted",
        "test_newer_versions_reports_without_applying",
        "test_test_run_resumes_on_its_snapshot_after_draft_changes",
        "test_test_snapshot_read_needs_the_agents_read_access",
        "test_approval_view_renders_diff_and_refuses_stale_revision",
        # oaf-api#51: agent tests, publish's check and its audited override, the event job.
        "test_publish_blocked_by_failing_test",
        "test_publish_override_of_failing_test_is_audited",
        "test_test_from_summary_only_run_is_refused",
        "test_event_job_writes_only_listed_tables",
        # Slice 3: the rest of the profile and the publish checks.
        "test_newer_tool_version_does_not_change_published_pin",
        "test_publish_refused_when_publisher_cannot_use_connection",
        "test_publish_refused_for_enters_box_connection_on_runner_labels",
        "test_frozen_definition_carries_bound_connections_and_labels",
        "test_engine_setting_not_supported_is_refused",
        "test_long_lived_marker_and_idle_pause_are_frozen_with_the_version",
        "test_publish_refuses_private_loopback_metadata_or_internal_allowed_host",
        "test_count_versions_using_provider_counts_fallbacks_too",
        "test_get_frozen_never_changes_for_a_version",
        "test_a_returned_draft_is_a_copy_of_the_stored_one",
        # oaf-api#55: the owner export and the pre-upgrade check (M2's and M17's callers).
        "test_export_for_tenant_contains_no_secret",
        "test_upgrade_check_reports_missing_tool_engine_or_node_kind",
        # REAL_ONLY: getAgent's ETag over HTTP.
        "test_conditional_get_returns_304_when_unchanged",
        # EditLockStoreSuite: every name.
        "test_store_if_round_trips_the_state",
        "test_store_if_refuses_a_stale_or_unexpected_version",
        "test_two_concurrent_acquires_exactly_one_wins",
        "test_many_concurrent_acquires_exactly_one_wins",
        "test_concurrent_acquires_of_an_expired_lock_exactly_one_wins",
        "test_renew_racing_a_takeover_leaves_the_admin_holding_it",
    }
)


#: The suite's engines (``M06Harness``): one supporting what the suite's agents ask for,
#: reasoning strategy included (M07 ruling 2), and ``limited_engine``, which supports only
#: ``verbosity`` (M07's ``FakeEngine`` default).
SUITE_ENGINE = EngineDescriptor(
    engine_id="suite",
    version="1.0.0",
    image_digest="sha256:" + "d" * 64,
    supported_settings=frozenset(
        {"verbosity", "reasoning_strategy", "memory.conversation", "max_turns"}
    ),
    supported_provider_protocols=frozenset({"openai_chat", "anthropic_messages"}),
)
LIMITED_ENGINE = EngineDescriptor(
    engine_id="limited",
    version="1.0.0",
    image_digest="sha256:" + "e" * 64,
    supported_settings=frozenset({"verbosity"}),
    supported_provider_protocols=frozenset({"openai_chat", "anthropic_messages"}),
)
DEFAULT_LABEL, DEFAULT_MODEL = "prv_default", "default-model"


class _Agents:
    """``harness.agents``: the real ``PostgresAgents``, and ``check_upgrade_compatibility`` as
    M17's command runs it -- as ``oaf_maint`` with no credential (R6), over ``AgentUpgradeCheck``
    rather than the request-scoped service."""

    def __init__(self, real: RealAgentsHarness) -> None:
        self._real = real

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real.service, name)

    async def check_upgrade_compatibility(self, target: PlatformRelease) -> Any:
        return await self._real.upgrade_check().check_upgrade_compatibility(target)


class SuiteHarness:
    """``M06Harness``'s steps over ``RealAgentsHarness``, acting as one labelled user."""

    kind = "in_process"
    tenant = "t1"
    limited_engine = (LIMITED_ENGINE.engine_id, LIMITED_ENGINE.version)

    def __init__(self, real: RealAgentsHarness, user: str = "usr_default", role: Role = "builder"):
        self.real = real
        self.user = user
        self.role = role
        self.agents = _Agents(real)

    # --- acting ---------------------------------------------------------------------------

    def as_user(self, user: str, role: Role = "builder") -> "SuiteHarness":
        return SuiteHarness(self.real, user, role)

    def as_assistant(self, user: str) -> "SuiteHarness":
        """The meta assistant's ``run`` acting for ``user`` (OpenAgenticFramework#597's roll back
        refusal): its kind is what is refused, before anything is read."""
        return _AssistantHarness(self.real, user, self.role)

    # --- changing a published agent (OpenAgenticFramework#597) --------------------------------

    async def trigger_moves(self, agent: str) -> list[tuple[int, bool]]:
        return list(self.real.triggers.moves.get(agent, []))

    def delay_next_trigger_move(self) -> asyncio.Event:
        released = asyncio.Event()
        service = self.real.service

        async def hold() -> None:
            service._before_follow = None  # one move only
            await released.wait()

        service._before_follow = hold
        return released

    async def rollback(self, agent: str, version: int) -> Outcome:
        return await self._outcome(self.agents.rollback_agent(await self.caller(), agent, version))

    async def agent_state(self, agent: str) -> AgentState:
        found = await self.agents.get_agent(await self.caller(), agent)
        return AgentState(
            current_version=found.current_version,
            first_published_at=found.first_published_at,
            unpublished_changes=found.unpublished_changes,
        )

    async def caller(self) -> TenantContext:
        users: dict[tuple[str, str], TenantContext] = self.real.__dict__.setdefault("_users", {})
        key = (self.user, self.role)
        if key not in users:
            users[key] = await self.real.context(self.tenant, "session", self.role)
        return users[key]

    async def context(self, tenant: str, kind: Any, role: Role | None = None) -> TenantContext:
        return await self.real.context(tenant, kind, role)

    async def firing_job_context(self, pins: TriggerTarget | None) -> TenantContext:
        """A webhook firing's bound ``job`` of this tenant, its new trigger pinning ``pins`` in
        M11's stand-in row; ``None`` is a plain job bound to no firing (oaf-kernel#218)."""
        pin = None if pins is None else (pins.kind, pins.id, pins.version)
        return await self.real.m01.pinned_firing_job(self.tenant, pin)

    async def advance(self, delta: Any) -> None:
        await self.real.advance(delta)

    @staticmethod
    async def _outcome(awaitable: Any) -> Outcome:
        try:
            value = await awaitable
        except ApiError as exc:
            return Outcome(error_code=exc.code, details=dict(exc.details or {}))
        return Outcome(value=value)

    # --- steps ----------------------------------------------------------------------------

    # --- the catalogue the suite plants ------------------------------------------------------

    def provider(self, label: str) -> str:
        """A real ``prv_`` id behind ``label``, the same one every time."""
        labels: dict[str, str] = self.real.__dict__.setdefault("_providers", {})
        if label not in labels:
            labels[label] = new_id("prv")
        return labels[label]

    async def add_model(
        self,
        provider: str,
        model_name: str,
        *,
        context_window: int | None,
        tools: bool = True,
        reasoning_modes: Any = (),
    ) -> None:
        # Structured output on every suite model: the suite's agents set output schemas without
        # choosing a model for it. The refusal is measured in ``tests/m06/test_profile.py``.
        self.real.models.add(
            self.provider(provider),
            model_name,
            context_window=context_window,
            capabilities=ModelCapabilities(
                tools=tools, reasoning_modes=list(reasoning_modes), structured_output_native=True
            ),
        )

    async def add_tool(self, tool_id: str, schema_version: int) -> None:
        self.real.add_tool(tool_id, schema_version)

    async def add_connection(
        self, *, created_by: str | None = None, enters_box: bool = False
    ) -> str:
        """Usable only by the user who created it (M1 ``connection.use``): the suite's user label,
        in whichever role it acts, since each (label, role) is its own real user here."""
        creator = created_by or self.user
        users: dict[tuple[str, str], TenantContext] = self.real.__dict__.setdefault("_users", {})

        def by_creator(actor_id: str) -> bool:
            return any(
                label == creator and c.actor.id == actor_id for (label, _), c in users.items()
            )

        return self.real.connections.add(enters_box=enters_box, usable_by=by_creator)

    planted_secret = "planted-connection-secret-value"

    def _change(self, fields: dict[str, Any]) -> AgentDraftChange:
        """The suite's field names, as ``updateAgentDraft`` spells them."""
        fields = dict(fields)
        if isinstance(fields.get("model"), tuple):
            label, model_name = fields.pop("model")
            fields["model"] = AgentModelChoice(
                provider_id=self.provider(label), model_name=model_name
            )
        if isinstance(fields.get("fallback"), list):
            fields["fallback"] = [
                AgentModelChoice(provider_id=self.provider(label), model_name=model_name)
                for label, model_name in fields["fallback"]
            ]
        if "engine_id" in fields:
            fields["engine"] = EngineChoice(
                engine_id=fields.pop("engine_id"), version=fields.pop("engine_version")
            )
        limits = fields.pop("limits", None)
        if limits is not None:
            fields["max_steps"] = limits.get("max_steps")
            fields["max_run_time"] = limits.get("max_run_time_s")
            fields["idle_pause"] = limits.get("idle_pause_s")
        return AgentDraftChange(**fields)

    async def create(self, name: str, *, as_user: str | None = None, **fields: Any) -> str:
        acting = self if as_user is None else self.as_user(as_user)
        ctx = await acting.caller()
        agent = await self.agents.create_agent(ctx, name, None)
        fields.setdefault("prompt", "")
        fields.setdefault("model", (DEFAULT_LABEL, DEFAULT_MODEL))
        if "engine_id" not in fields:
            fields["engine_id"], fields["engine_version"] = (
                SUITE_ENGINE.engine_id,
                SUITE_ENGINE.version,
            )
        change = self._change(fields)
        await self.agents.update_agent_draft(ctx, agent.id, agent.revision, change)
        return agent.id

    async def get_with_etag(self, agent: str, etag: str | None) -> tuple[int, str]:
        """``getAgent`` over the real router, with ``If-None-Match`` when ``etag`` is given."""
        ctx = await self.caller()
        app = FastAPI()
        install_error_handler(app)
        app.include_router(
            agents_router(self.agents),
            prefix="/v1",
        )
        app.dependency_overrides[current_context] = lambda: ctx
        headers = {} if etag is None else {"If-None-Match": etag}
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://api.test"
        ) as http:
            answer = await http.get(f"/v1/agents/{agent}", headers=headers)
        return answer.status_code, answer.headers.get("etag", "")

    async def read_draft(self, agent: str) -> Any:
        """The draft as ``getAgent`` hands it back, with its mappings as plain dicts."""
        found = await self.agents.get_agent(await self.caller(), agent)
        return SimpleNamespace(**found.model_dump())

    async def revision(self, agent: str) -> int:
        row = self.real.su.execute(
            "SELECT draft_revision FROM m06_agents.agents WHERE id = %s",
            (to_uuid(agent, "agt"),),
        ).fetchone()
        assert row is not None
        return int(row[0])

    async def edit(self, agent: str, *, if_match: int | None = None, **fields: Any) -> Outcome:
        revision = await self.revision(agent) if if_match is None else if_match
        try:
            change = self._change(fields)
        except ApiError as exc:
            return Outcome(error_code=exc.code, details=dict(exc.details or {}))
        return await self._outcome(
            self.agents.update_agent_draft(await self.caller(), agent, revision, change)
        )

    async def share(self, agent: str, user: str) -> None:
        ctx = await self.as_user(user).caller()
        self.real.su.execute(
            "INSERT INTO m01_identity.shares (tenant_id, target_kind, target_id, user_id, actions) "
            "VALUES (%s, 'agent', %s, %s, ARRAY['agent.read', 'agent.edit', 'agent.publish'])",
            (to_uuid(ctx.tenant_id, "ten"), agent, to_uuid(ctx.actor.id, "usr")),
        )

    async def lock(self, agent: str) -> Outcome:
        return await self._outcome(self.agents.acquire_lock(await self.caller(), agent))

    async def takeover(self, agent: str) -> Outcome:
        return await self._outcome(self.agents.take_over_lock(await self.caller(), agent))

    async def publish(
        self,
        agent: str,
        *,
        override_reason: str | None = None,
        approved_action_id: str | None = None,
    ) -> Outcome:
        assert approved_action_id is None, "the meta assistant's approved actions are oaf-api#53"
        outcome = await self._outcome(
            self.agents.publish_agent(
                await self.caller(),
                agent,
                await self.revision(agent),
                override_reason=override_reason,
            )
        )
        if outcome.error_code is not None:
            return outcome
        published = outcome.value
        return Outcome(
            agent_id=agent,
            version=AgentVersionRef(id=agent, version=published.version),
            frozen=published.definition,
            value=published,
        )

    async def stop(self, agent: str, *, cancel_running: bool = False) -> Outcome:
        return await self._outcome(
            self.agents.stop_agent(await self.caller(), agent, cancel_running=cancel_running)
        )

    async def copy(self, agent: str, name: str | None = None) -> Outcome:
        outcome = await self._outcome(self.agents.copy_agent(await self.caller(), agent, name))
        if outcome.error_code is not None:
            return outcome
        return Outcome(agent_id=outcome.value.id, value=outcome.value)

    async def delete(self, agent: str) -> Outcome:
        return await self._outcome(self.agents.delete_agent(await self.caller(), agent))

    # --- agent tests and test runs (oaf-api#51) ------------------------------------------
    #
    # Test runs go through ``PostgresAgentTests`` over the harness's in-memory M9 (``FakeM9``):
    # ``startAgentTestRun`` freezes a snapshot and starts a test run on it, and every claim reads
    # the snapshot back with ``get_test_snapshot``, as M9 does. An outcome is recorded by the
    # ``run.run.*`` event job (``record_test_run``) as the event worker's login under a ``job``.

    async def start_test_run(
        self, agent: str, input: dict[str, Any], *, approved_action_id: str | None = None
    ) -> Outcome:
        assert approved_action_id is None, "the meta assistant's approved actions are oaf-api#53"
        outcome = await self._outcome(
            self.real.tests.start_test_run(
                await self.caller(), agent, StartAgentTestRunRequest(input=input)
            )
        )
        if outcome.error_code is not None:
            return outcome
        return Outcome(agent_id=agent, value=outcome.value)

    async def test_snapshot_id(self, run_id: str) -> str:
        snapshot = self.real.m9.runs[run_id].definition.test_snapshot_id
        assert snapshot is not None
        return snapshot

    async def test_run_definition(self, run_id: str) -> Any:
        return await self.agents.get_test_snapshot(
            await self.caller(), await self.test_snapshot_id(run_id)
        )

    async def create_test(self, agent: str, case: TestCase) -> Outcome:
        outcome = await self._outcome(
            self.real.tests.create_test(
                await self.caller(),
                agent,
                CreateAgentTestRequest(input=case.input, assertions=list(case.assertions)),
            )
        )
        if outcome.error_code is not None:
            return outcome
        return Outcome(agent_id=agent, value=outcome.value.id)

    async def add_test(self, agent: str, case: TestCase, output: Any) -> str:
        """The test, then a test run of the draft as it is now that produces ``output``, ended by
        M9 and recorded by the event job."""
        ctx = await self.caller()
        test = await self.real.tests.create_test(
            ctx, agent, CreateAgentTestRequest(input=case.input, assertions=list(case.assertions))
        )
        started = await self.real.tests.run_tests(
            ctx, agent, RunAgentTestsRequest(test_ids=[test.id])
        )
        [entry] = started.runs
        await self.real.end_test_run(self.tenant, entry.run_id, output=dict(output))
        return test.id

    async def finished_run(self, agent: str, *, summary_only: bool) -> str:
        """A run of the agent's published version, ended by M9, keeping its data or not."""
        ctx = await self.caller()
        version = await self.agents.current_published(ctx, agent)
        run = await self.real.m9.start_run(
            ctx,
            StartRunRequest(
                definition=DefinitionRef(kind="agent", id=agent, version=version.version),
                input={"message": "hello"},
                idempotency_key=f"finished:{agent}:{summary_only}",
            ),
        )
        self.real.m9.end(run.id, output={"answer": "planted"}, summary_only=summary_only)
        return run.id

    async def test_from_run(self, agent: str, run_id: str) -> Outcome:
        return await self._outcome(
            self.real.tests.create_test_from_run(
                await self.caller(), agent, CreateAgentTestFromRunRequest(run_id=run_id)
            )
        )

    async def tables_written_by_event_job(self, agent: str) -> set[str]:
        """Run a test of ``agent`` to its end and report the ``m06_agents`` tables whose content
        the event job changed, read as the cluster administrator before and after."""
        ctx = await self.caller()
        test = await self.real.tests.create_test(
            ctx,
            agent,
            CreateAgentTestRequest(
                input={"message": "hi"}, assertions=[Contains(path="answer", text="yes")]
            ),
        )
        started = await self.real.tests.run_tests(
            ctx, agent, RunAgentTestsRequest(test_ids=[test.id])
        )
        before = self._table_digests()
        await self.real.end_test_run(self.tenant, started.runs[0].run_id, output={"answer": "yes"})
        after = self._table_digests()
        return {t for t in after if after[t] != before.get(t)}

    def _table_digests(self) -> dict[str, str]:
        tables = [
            r[0]
            for r in self.real.su.execute(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'm06_agents' ORDER BY 1"
            ).fetchall()
        ]
        digests: dict[str, str] = {}
        for table in tables:
            row = self.real.su.execute(
                f"SELECT md5(COALESCE(string_agg(t::text, '|' ORDER BY t::text), '')) "  # noqa: S608
                f"FROM m06_agents.{table} t"
            ).fetchone()
            digests[table] = row[0] if row else ""
        return digests

    async def events(self, agent: str) -> list[tuple[str, dict[str, Any]]]:
        """Every event of M6's outbox about ``agent``, in order, read as the cluster
        administrator."""
        rows = self.real.su.execute(
            "SELECT type, payload FROM m06_agents.outbox WHERE payload ->> 'agent_id' = %s "
            "ORDER BY seq",
            (agent,),
        ).fetchall()
        return [(r[0], dict(r[1])) for r in rows]

    async def audit(self, agent: str) -> list[tuple[str, str]]:
        rows = self.real.su.execute(
            "SELECT action, source FROM m13_observability.audit_entries "
            "WHERE target_id = %s ORDER BY at, action",
            (agent,),
        ).fetchall()
        return [(r[0], r[1]) for r in rows]


@pytest.fixture
async def real(install: Install, fresh_db: str) -> AsyncIterator[RealAgentsHarness]:
    h = RealAgentsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


class _AssistantHarness(SuiteHarness):
    async def caller(self) -> TenantContext:
        run = await self.real.context(self.tenant, "run")
        return run.model_copy(update={"source": "assistant"})


class TestM06AgentsReal(M06AgentsSuite):
    @pytest.fixture
    async def harness(self, real: RealAgentsHarness) -> SuiteHarness:
        suite = SuiteHarness(real)
        real.engines.descriptors_ = (MINIMAL, SUITE_ENGINE, LIMITED_ENGINE)
        await suite.add_model(
            DEFAULT_LABEL, DEFAULT_MODEL, context_window=128_000, reasoning_modes=("low", "high")
        )
        real.models.defaults = ModelDefaults(
            new_agent_model=ModelRef(
                provider_id=suite.provider(DEFAULT_LABEL), model_name=DEFAULT_MODEL
            )
        )
        return suite


class _OneAgentStore:
    """The suite names one fixed key (``agent:lock-suite``); M6's store keys a lock by agent.
    This maps that key to one real agent of the caller's tenant and passes everything through,
    so the compare-and-set under test is ``PostgresLockStore``'s own."""

    def __init__(self, store: PostgresLockStore, agent_id: str) -> None:
        self._store = store
        self._agent_id = agent_id

    def _key(self, key: str) -> str:
        assert key == KEY, key
        return self._agent_id

    async def load(self, key: str) -> LockState | None:
        return await self._store.load(self._key(key))

    async def store_if(self, key: str, expected_version: int | None, state: LockState) -> None:
        await self._store.store_if(self._key(key), expected_version, state)


class TestM06LockStoreReal(EditLockStoreSuite):
    @pytest.fixture
    async def lock_store(self, real: RealAgentsHarness) -> _OneAgentStore:  # type: ignore[override]
        ctx = await real.context("t1", "session", "builder")
        agent = await real.service.create_agent(ctx, "Locked", None)
        # An empty store: the creator's lock is removed, so the suite starts from no lock.
        real.su.execute(
            "DELETE FROM m06_agents.edit_locks WHERE agent_id = %s", (to_uuid(agent.id, "agt"),)
        )
        return _OneAgentStore(PostgresLockStore(real.engine, ctx), agent.id)
