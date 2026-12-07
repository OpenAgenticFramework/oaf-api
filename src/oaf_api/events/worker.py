# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``oaf-worker``: the module event worker's job loop and its process (oaf-api#14).

``JobRunner.run_once`` takes one event job of its consumer through ``oaf.dequeue_event_job``,
which mints a ``job`` credential in the job's own tenant, and runs the job's handler under that
credential. Then, in a transaction scoped to the same credential, ``oaf.finish_event_job`` marks
the job done, or returns it to the queue with a back-off when the handler raised (``cancelled``
after the tenth attempt). Only the job's own credential may finish it (``oaf/0020``).

A worker that dies between the two leaves the job ``taken``; once its lease -- the credential's 15
minutes -- has run out, the next dequeue takes it again under a new credential, and the old one can
no longer finish it.

**No bearer value leaves this file.** The dequeue returns the job value; it is hashed at once, the
hash goes into the context (``SecretStr``, never logged), and the value itself is dropped. The
internal calls forward the hash and the tenant, as ADR 0020 point 4 requires. A failed handler is
logged by its exception's type alone: its message may quote a request.

**Wake-ups.** A 5 s backstop poll (ADR 0015). Phase 1's emitters raise no ``NOTIFY`` yet, so there
is no channel to listen on; a notification would shorten the wait and change nothing else.
"""

import argparse
import asyncio
import hashlib
import logging
import signal
from collections.abc import Sequence
from contextlib import AsyncExitStack
from typing import Any, Literal

import httpx
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m01_identity import (
    IdentityInternalV1,
    MemberContact,
    MembersWithRole,
    Role,
)
from oaf_kernel.contracts.m08_workflows import CurrentPublishedRequest, WorkflowsInternalV1
from oaf_kernel.contracts.m09_orchestrator import (
    DefinitionRef,
    GetRunRequest,
    GetStepItemsRequest,
    OrchestratorInternalV1,
    Run,
    StartRunRequest,
)
from oaf_kernel.contracts.m13_observability import (
    ObservabilityInternalV1,
    SendEmail,
    SendResult,
    TenantedEmailTemplate,
)
from oaf_kernel.db import bind_credential, no_tenant_transaction, scoped_transaction
from oaf_kernel.ids import from_uuid, new_id
from oaf_kernel.internal.http import internal_client
from oaf_kernel.internal.idempotency import idempotency_key
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.app import _read_service_token, check_database_login
from oaf_api.db.login import login_engine
from oaf_api.events.dispatch import (
    Dispatch,
    agent_tests,
    assistant_runs,
    phase_three,
    workflow_tests,
)
from oaf_api.events.reader import EventSource, OutboxReader
from oaf_api.m02_tenancy.outbox import RestoredBuyers, TenancyEventSource
from oaf_api.m03_vault.events import VaultEventSource
from oaf_api.m04_providers.events import ProvidersEventSource
from oaf_api.m05_tools.events import ToolsEventSource
from oaf_api.m06_agents.events import RunReader, TestRunEnded
from oaf_api.m08_workflows.consumer import RunReader as WorkflowRunReader
from oaf_api.m08_workflows.consumer import WorkflowTestRunEnded
from oaf_api.m09_orchestrator.events import OrchestratorEventSource
from oaf_api.m11_triggers.events import TriggersEventSource
from oaf_api.m13_observability.alerts import (
    AlertWorkflowDelivery,
    DefaultAlertRules,
    PostgresAlerts,
)
from oaf_api.m13_observability.consumers import (
    AlertConsumer,
    DefaultRulesConsumer,
    EventCursors,
    email_idempotency_key,
)
from oaf_api.m15_assistant.events import RunEnded as AssistantRunEnded
from oaf_api.m18_files.events import FilesEventSource
from oaf_api.settings import Settings

logger = logging.getLogger(__name__)

#: The database login of this process (rules.md 15): the event worker adds no role.
WORKER_ROLE = "oaf_worker"
#: ADR 0015's backstop poll.
POLL_SECONDS = 5.0
#: A job's lease: the 15 minutes its credential lives (``oaf.dequeue_event_job``, ``oaf/0020``).
LEASE_SECONDS = 15 * 60
#: How long a handler may run. A minute under the lease, so the finish still runs under a live
#: credential; a handler past it is a failed attempt, not a worker blocked for good.
HANDLER_DEADLINE_SECONDS = LEASE_SECONDS - 60
# A drain stops after this many rounds even if work keeps arriving, so one call is bounded.
_MAX_ROUNDS = 1000

_DEQUEUE = text(
    "SELECT job_id, job_tenant_id, consumer, event_id, attempts, credential "
    "FROM oaf.dequeue_event_job(:consumer)"
)
_FINISH = text("SELECT oaf.finish_event_job(:job, :ok)")


class JobRunner:
    """One consumer's event jobs, one at a time."""

    def __init__(self, engine: AsyncEngine, dispatch: Dispatch, cursors: EventCursors) -> None:
        self._engine = engine
        self._dispatch = dispatch
        self._cursors = cursors

    async def run_once(self) -> int:
        """Take one due job and run it: ``1``, or ``0`` when none is due."""
        async with no_tenant_transaction(self._engine) as conn:
            row = (
                await conn.execute(_DEQUEUE, {"consumer": self._dispatch.consumer})
            ).one_or_none()
            if row is None:
                return 0
            typed = await self._cursors.job_type(conn, row.job_id)
        ctx = TenantContext(
            tenant_id=from_uuid(row.job_tenant_id, "ten"),
            # The credential's subject is the job, so this is the actor M1 resolves it to.
            actor=Actor(kind="job", id=from_uuid(row.job_id, "job")),
            credential="job",
            credential_hash=SecretStr(hashlib.sha256(row.credential.encode()).hexdigest()),
            source="system",
            request_id=new_id("req"),
        )
        job = row.job_id
        event_id = row.event_id
        del row  # the bearer value: nothing below needs it
        handler = None if typed is None else self._dispatch.handler(typed[1])
        ok = False
        if handler is None:
            # Not queued by this worker, or of a type it no longer handles: retried, then
            # cancelled, rather than marked done with nothing done.
            logger.warning("event job %s has no handler", ctx.actor.id)
        else:
            try:
                with bind_credential(ctx):
                    async with asyncio.timeout(HANDLER_DEADLINE_SECONDS):
                        await handler(ctx, event_id)
                ok = True
            # TimeoutError included: a handler past its deadline is a failed attempt.
            except Exception as exc:  # noqa: BLE001 -- any failure is a retry, named by type
                logger.warning("event job %s failed (%s)", ctx.actor.id, type(exc).__name__)
        job_id = ctx.actor.id
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                outcome = (await conn.execute(_FINISH, {"job": job, "ok": ok})).scalar_one()
        except Exception as exc:  # noqa: BLE001 -- the lease runs out and the job is taken again
            logger.warning("event job %s could not be finished (%s)", job_id, type(exc).__name__)
            return 1
        if outcome == "cancelled":
            logger.error("event job %s cancelled after its last attempt", job_id)
        return 1


class Worker:
    """``poll`` every subscription and ``run_once`` until both have nothing left.

    One ``JobRunner`` per consumer: M13's (``dispatch``), and each of ``more`` (the M6, M8 and M15
    run-end consumers, once M9's source can say which run ended)."""

    def __init__(
        self,
        reader: OutboxReader,
        runner: JobRunner,
        dispatch: Dispatch,
        more: Sequence[tuple[JobRunner, Dispatch]] = (),
        alert_jobs: "AlertJobs | None" = None,
    ) -> None:
        self._reader = reader
        self._runner = runner
        self._dispatch = dispatch
        self._consumers = [(runner, dispatch), *more]
        self._alert_jobs = alert_jobs

    @property
    def dispatches(self) -> list[Dispatch]:
        return [d for _, d in self._consumers]

    async def drain(self) -> int:
        """Read, queue and run until nothing is left; the jobs run.

        **One emitter's failure is that emitter's.** M9's and M11's readers are migrated by their
        own repositories, after this one: until they have run, or if one of them is refused, its
        poll raises. That is logged every pass, by emitter and exception type, and the other
        subscriptions are still read and their jobs still run -- one missing reader must not stop
        every other consumer's mail. The failed poll's transaction rolls back, so its cursor has
        not moved and the next pass reads the same events.
        """
        ran = 0
        for _ in range(_MAX_ROUNDS):
            read = 0
            for sub in (s for _, d in self._consumers for s in d.subscriptions):
                try:
                    read += await self._reader.poll(
                        sub.emitter,
                        sub.consumer,
                        sub.types,
                        sub.inline,
                        from_head=sub.from_head,
                        subject_of=sub.subject_of,
                        needs_subject=sub.needs_subject,
                    )
                except Exception as exc:  # noqa: BLE001 -- reported, and the others still run
                    logger.warning(
                        "event worker could not read %s for %s (%s)",
                        sub.emitter,
                        sub.consumer,
                        type(exc).__name__,
                    )
            took = 0
            for runner, _ in self._consumers:
                mine = 0
                while mine < _MAX_ROUNDS and await runner.run_once():
                    mine += 1
                took += mine
            if self._alert_jobs is not None:
                # After M13's consumer, so an alert raised this round is delivered in it.
                mine = 0
                while mine < _MAX_ROUNDS and await self._alert_jobs.run_once():
                    mine += 1
                took += mine
            ran += took
            if read == 0 and took == 0:
                return ran
        return ran


class _InternalMembers:
    """M1's ``list_members_with_role`` over the internal listener, under the job credential."""

    def __init__(self, client: Any) -> None:
        self._client = client

    async def list_members_with_role(
        self, ctx: TenantContext, roles: Sequence[Role]
    ) -> Sequence[MemberContact]:
        with bind_credential(ctx):
            answer = await self._client.list_members_with_role(MembersWithRole(roles=list(roles)))
        return list(answer.members)


class _InternalEmail:
    """M13's ``send_email`` over the internal listener, under the job credential, with a key that
    is the same on every attempt of the job."""

    def __init__(self, client: Any) -> None:
        self._client = client

    async def send_email(
        self,
        ctx: TenantContext,
        template: TenantedEmailTemplate,
        to: str,
        language: Literal["en", "es"],
        params: dict[str, str],
    ) -> SendResult:
        request = SendEmail(template=template, to=to, language=language, params=params)
        with bind_credential(ctx), idempotency_key(email_idempotency_key(ctx, template, to)):
            result: SendResult = await self._client.send_email(request)
        return result

    async def send_alert(
        self,
        ctx: TenantContext,
        to: str,
        language: Literal["en", "es"],
        params: dict[str, str],
        key: str,
    ) -> SendResult:
        """The ``alert`` template, under the alert's own key (``alerts.alert_mail_key``): the same
        on every attempt, whichever job delivers it."""
        request = SendEmail(template="alert", to=to, language=language, params=params)
        with bind_credential(ctx), idempotency_key(key):
            result: SendResult = await self._client.send_email(request)
        return result


class _InternalRuns:
    """M9's ``get_run`` and ``get_step_items`` over oaf-orchestrator's internal listener, under
    the job credential."""

    def __init__(self, client: Any) -> None:
        self._client = client

    async def get_run(self, ctx: TenantContext, run_id: str) -> Run:
        with bind_credential(ctx):
            run: Run = await self._client.get_run(GetRunRequest(run_id=run_id))
        return run

    async def get_step_items(
        self, ctx: TenantContext, run_id: str, node_id: str, item_index: int | None
    ) -> list[Any]:
        with bind_credential(ctx):
            found = await self._client.get_step_items(
                GetStepItemsRequest(run_id=run_id, node_id=node_id, item_index=item_index)
            )
        return list(found.items)


class _AlertRuns:
    """M8's ``current_published`` (this repository's internal listener) and M9's ``start_run``
    (oaf-orchestrator's), under the alert job's bound credential, for M13's workflow delivery."""

    def __init__(self, m08: Any, m09: Any) -> None:
        self._m08 = m08
        self._m09 = m09

    async def current_published(self, ctx: TenantContext, workflow_id: str) -> int:
        with bind_credential(ctx):
            found = await self._m08.current_published(
                CurrentPublishedRequest(workflow_id=workflow_id)
            )
        return int(found.ref.version)

    async def start_run(
        self,
        ctx: TenantContext,
        workflow_id: str,
        version: int,
        run_input: dict[str, Any],
        key: str,
    ) -> None:
        request = StartRunRequest(
            definition=DefinitionRef(kind="workflow", id=workflow_id, version=version),
            input=run_input,
            idempotency_key=key,
        )
        with bind_credential(ctx), idempotency_key(key):
            await self._m09.start_run(request)


class AlertJobs:
    """``Worker``'s view of M13's workflow delivery: ``run_once`` until none is due."""

    def __init__(self, delivery: AlertWorkflowDelivery) -> None:
        self._delivery = delivery

    async def run_once(self) -> int:
        return await self._delivery.run_once()


def build_worker(
    engine: AsyncEngine,
    token: SecretStr,
    api_internal_url: str,
    *,
    internal_transport: httpx.AsyncBaseTransport | None = None,
    extra_sources: Sequence[EventSource] = (),
    orchestrator_internal_url: str | None = None,
    runs: RunReader | None = None,
    workflow_runs: WorkflowRunReader | None = None,
) -> tuple[Worker, list[Any]]:
    """The worker over ``engine``, reaching M1 and M13 on the internal listener with ``token``.

    Returns the worker and the clients to close. ``internal_transport`` carries the calls in place
    of the network, so a test can drive the worker against a real internal app.

    M2's and M18's readers are this repository's. M9's ``read_run_events`` and M11's
    ``read_outbox`` are their own repositories' (oaf-orchestrator#51, oaf-triggers#16), called
    through ``m09_orchestrator/events.py`` and ``m11_triggers/events.py``; with them the worker
    subscribes M13's ``workflow_failed`` and ``watcher_stopped`` consumers. Phase 3 (oaf-api#54)
    adds a new tenant's default alert rules on M2's ``tenancy.tenant.created``, and M5's, M3's
    and M4's alert consumers through those modules' readers, which return the event's subject id
    (oaf-api#472); their cursors start at the head, so events from before the upgrade raise
    nothing (``dispatch.phase_three``). ``extra_sources`` replaces a source of the same name, or
    adds one, so a test can plant an emitter.

    **M6's run-end consumer** (oaf-api#51) is subscribed only when M9's source says it returns the
    run id and kind of a ``run.run.*`` event (``run_ids``; oaf-orchestrator#88). It reads the run
    from oaf-orchestrator (``orchestrator_internal_url``, or ``runs`` in a test) under the job's
    credential; with neither it is not subscribed either. **M8's** (oaf-api#60) is subscribed on
    the same condition, and also reads a named node's items (``get_step_items``); ``workflow_runs``
    stands in for the client in a test. **M15's** (oaf-api#599) closes the conversation of an
    assistant run that ended; it is subscribed on the same condition and reads nothing from M9.
    """
    m01_contract: Any = IdentityInternalV1
    m13_contract: Any = ObservabilityInternalV1
    m01 = internal_client(m01_contract, api_internal_url, token, transport=internal_transport)
    m13 = internal_client(m13_contract, api_internal_url, token, transport=internal_transport)
    cursors = EventCursors()
    members = _InternalMembers(m01)
    email = _InternalEmail(m13)
    sources: dict[str, EventSource] = {
        TenancyEventSource.name: TenancyEventSource(),
        FilesEventSource.name: FilesEventSource(),
        OrchestratorEventSource.name: OrchestratorEventSource(),
        TriggersEventSource.name: TriggersEventSource(),
        VaultEventSource.name: VaultEventSource(),
        ProvidersEventSource.name: ProvidersEventSource(),
        ToolsEventSource.name: ToolsEventSource(),
    }
    sources.update({s.name: s for s in extra_sources})
    alerts = AlertConsumer(engine, cursors, PostgresAlerts(engine, members, email))
    defaults = DefaultRulesConsumer(DefaultAlertRules(engine))
    dispatch = phase_three(
        members, email, RestoredBuyers(engine), alerts, defaults, emitters=frozenset(sources)
    )
    clients: list[Any] = [m01, m13]
    more: list[tuple[JobRunner, Dispatch]] = []
    alert_jobs: AlertJobs | None = None
    if orchestrator_internal_url is not None:
        # M13's workflow delivery (oaf-api#64): M8 on this listener, M9 on oaf-orchestrator's.
        m08_contract: Any = WorkflowsInternalV1
        m09_alerts_contract: Any = OrchestratorInternalV1
        m08 = internal_client(m08_contract, api_internal_url, token, transport=internal_transport)
        m09_alerts = internal_client(
            m09_alerts_contract, orchestrator_internal_url, token, transport=internal_transport
        )
        clients.extend([m08, m09_alerts])
        alert_jobs = AlertJobs(AlertWorkflowDelivery(engine, _AlertRuns(m08, m09_alerts)))
    if getattr(sources[OrchestratorEventSource.name], "run_ids", False):
        # M15's (oaf-api#599) reads nothing from M9, so it needs no orchestrator client.
        assistant = assistant_runs(AssistantRunEnded(engine, cursors))
        more.append((JobRunner(engine, assistant, cursors), assistant))
        if runs is None and orchestrator_internal_url is not None:
            m09_contract: Any = OrchestratorInternalV1
            m09 = internal_client(
                m09_contract, orchestrator_internal_url, token, transport=internal_transport
            )
            clients.append(m09)
            internal_runs = _InternalRuns(m09)
            runs = internal_runs
            if workflow_runs is None:
                workflow_runs = internal_runs
        if runs is not None:
            tests = agent_tests(TestRunEnded(engine, cursors, runs))
            more.append((JobRunner(engine, tests, cursors), tests))
        if workflow_runs is not None:
            wf_tests = workflow_tests(WorkflowTestRunEnded(engine, cursors, workflow_runs))
            more.append((JobRunner(engine, wf_tests, cursors), wf_tests))
    worker = Worker(
        OutboxReader(engine, sources, cursors),
        JobRunner(engine, dispatch, cursors),
        dispatch,
        more,
        alert_jobs,
    )
    return worker, clients


async def _serve(settings: Settings, stop: asyncio.Event) -> None:
    conninfo = SecretStr(settings.database_conninfo())  # holds the password
    if settings.database_role() != WORKER_ROLE:
        raise SystemExit(
            f"oaf-worker must log in as {WORKER_ROLE!r}, not {settings.database_role()!r}: set "
            f"OAF_DATABASE_USER={WORKER_ROLE} with that role's own password file"
        )
    token = _read_service_token(settings.service_token_file)
    if token is None:
        raise SystemExit("oaf-worker needs its service token: set OAF_SERVICE_TOKEN_FILE")
    await asyncio.to_thread(check_database_login, conninfo, WORKER_ROLE)
    engine = login_engine(conninfo.get_secret_value(), pool_pre_ping=True)
    async with AsyncExitStack() as stack:
        stack.push_async_callback(engine.dispose)
        worker, clients = build_worker(
            engine,
            token,
            settings.api_internal_url,
            orchestrator_internal_url=settings.orchestrator_internal_url,
        )
        for client in clients:
            stack.push_async_callback(client.aclose)
        while not stop.is_set():
            try:
                await worker.drain()
            except Exception as exc:  # noqa: BLE001 -- the database or listener is away; retry
                logger.warning("event worker pass failed (%s)", type(exc).__name__)
            try:
                await asyncio.wait_for(stop.wait(), timeout=POLL_SECONDS)
            except TimeoutError:
                pass


def main(argv: Sequence[str] | None = None) -> int:
    """Run the module event worker until SIGTERM or SIGINT."""
    parser = argparse.ArgumentParser(
        prog="oaf-worker",
        description="The module event worker: reads module outboxes and runs event jobs.",
    )
    parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO)

    async def run() -> None:
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, stop.set)
        await _serve(Settings(), stop)

    asyncio.run(run())
    return 0
