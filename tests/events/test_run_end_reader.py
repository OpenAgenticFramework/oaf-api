# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M9's run-end events reach M6's run-end consumer through the production reader
(OpenAgenticFramework#76).

``OrchestratorEventSource`` read only the first four columns of ``read_run_events`` and said
``run_ids = False``, so the production worker never subscribed M6's ``record_test_run`` (nor M8's):
every saved agent test stayed ``pending`` while its run had already succeeded. Measured on the
phase 3 exit stack: four test runs succeeded within five seconds, with answers their assertions
accept, and all four ``agent_test_results`` rows kept ``passed`` and ``completed_at`` NULL.

**What is real.** The reader is M9's ``0003u`` body exactly as the migration writes it, checked
against the digest oaf-api's guard publishes for that revision, owned and granted as there, over
the tables reduced to the columns it reads (``test_alert_readers`` does the same for ``0003i``).
The worker is the production ``build_worker`` with the production source; only M9's ``get_run`` is
planted, because oaf-orchestrator's listener is not in this process.
"""

import json
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m09_orchestrator import Run
from oaf_kernel.ids import to_uuid
from pydantic import SecretStr

from oaf_api.db.guard.migration_text import EXTERNAL_DIR, body_digest
from oaf_api.events.worker import build_worker
from oaf_api.m09_orchestrator.events import OrchestratorEventSource
from tests.events.conftest import WORKER_TOKEN, World
from tests.events.test_alert_readers import M09_READ_RUN_EVENTS, M09_SCHEMA

pytestmark = pytest.mark.usefixtures("install")

SIGNATURE = "m09_orchestrator.read_run_events(bigint,integer)"
REVISION = "0003u_run_events_run_id"

# Copied from oaf-orchestrator's ``0003u_run_events_run_id`` (READ_RUN_EVENTS); the digest test
# below fails if it drifts from what that revision publishes.
M09_READ_RUN_EVENTS_0003U = """
CREATE FUNCTION m09_orchestrator.read_run_events(p_after bigint, p_limit integer)
RETURNS TABLE (xact bigint, event_id uuid, event_type text, subject_id text, run_id uuid,
               run_kind text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $read_run_events$
DECLARE
  horizon xid8 := LEAST(pg_snapshot_xmin(pg_current_snapshot()), pg_current_xact_id_if_assigned());
  after_xact xid8 := GREATEST(COALESCE(p_after, 0), 0)::text::xid8;
  last_xact xid8;
BEGIN
  IF session_user <> 'oaf_worker' THEN
    RAISE EXCEPTION 'read_run_events: the module event worker only' USING ERRCODE = '42501';
  END IF;
  SELECT max(w.xact) INTO last_xact
    FROM (SELECT e.xact FROM m09_orchestrator.run_events e
           WHERE e.xact > after_xact AND e.xact < horizon
           ORDER BY e.xact, e.tenant_id, e.run_id, e.seq
           LIMIT LEAST(GREATEST(COALESCE(p_limit, 100), 1), 1000)) w;
  RETURN QUERY
    SELECT e.xact::text::bigint, e.id, e.type,
           CASE WHEN e.type = 'run.run.failed' AND r.definition_kind = 'workflow'
                     AND r.definition_id ~ '^wf_[0-9a-f]{32}$'
                THEN r.definition_id END,
           CASE WHEN e.type LIKE 'run.run.%' THEN e.run_id END,
           CASE WHEN e.type LIKE 'run.run.%' THEN r.definition_kind END
      FROM m09_orchestrator.run_events e
      LEFT JOIN m09_orchestrator.runs r ON r.tenant_id = e.tenant_id AND r.id = e.run_id
     WHERE e.xact > after_xact AND e.xact <= last_xact
     ORDER BY e.xact, e.tenant_id, e.run_id, e.seq;
END
$read_run_events$"""


def install_m09(world: World, reader: str) -> None:
    """M9's reduced tables and definers, with ``reader`` as ``read_run_events``."""
    for statement in M09_SCHEMA:
        world.su.execute(reader if statement == M09_READ_RUN_EVENTS else statement)
    world.su.commit()


def run_event(world: World, kind: str, definition_id: str, event_type: str) -> uuid.UUID:
    """A run's row and one event of it, as M9 writes them; the run's uuid."""
    tenant, run = to_uuid(world.publisher, "ten"), uuid.uuid4()
    world.su.execute(
        "INSERT INTO m09_orchestrator.runs (tenant_id, id, definition_kind, definition_id) "
        "VALUES (%s, %s, %s, %s)",
        (tenant, run, kind, definition_id),
    )
    world.su.execute(
        "INSERT INTO m09_orchestrator.run_events (tenant_id, run_id, seq, id, type, payload) "
        "VALUES (%s, %s, 1, %s, %s, '{}')",
        (tenant, run, uuid.uuid4(), event_type),
    )
    world.su.commit()
    return run


async def read_all(world: World) -> list[tuple[Any, ...]]:
    async with world.engine.connect() as conn:
        return list(await OrchestratorEventSource().read(conn, 0, 100))


def test_the_installed_0003u_reader_is_the_published_one(world: World) -> None:
    install_m09(world, M09_READ_RUN_EVENTS_0003U)
    artefact = json.loads((EXTERNAL_DIR / "m09_orchestrator.json").read_text())
    published = artefact["revisions"][REVISION]["definers"][SIGNATURE]["body_digest"]
    row = world.su.execute(
        "SELECT prosrc FROM pg_proc WHERE oid = %s::regprocedure", (SIGNATURE,)
    ).fetchone()
    assert row is not None
    assert body_digest(row[0]) == published


def test_the_production_source_says_it_returns_run_ids() -> None:
    """The flag the worker subscribes M6's and M8's run-end consumers on."""
    assert OrchestratorEventSource.run_ids is True


async def test_the_reader_returns_a_lifecycle_events_run_id_and_kind(world: World) -> None:
    """``run_<hex>`` and the run's kind for a ``run.run.*`` event; neither for any other type."""
    install_m09(world, M09_READ_RUN_EVENTS_0003U)
    ended = run_event(world, "agent", "agt_" + "a" * 32, "run.run.succeeded")
    other = run_event(world, "agent", "agt_" + "b" * 32, "run.llm_call.started")
    rows = await read_all(world)
    by_type = {r[2]: r for r in rows}
    assert len(rows) == 2
    assert by_type["run.run.succeeded"][4:] == ("run_" + ended.hex, "agent")
    assert by_type["run.llm_call.started"][4:] == (None, None)
    assert other != ended


async def test_a_database_still_on_0003i_reads_as_events_naming_no_run(world: World) -> None:
    """Four columns: read, not refused (M13's alerts ride the same reader), and no run named."""
    install_m09(world, M09_READ_RUN_EVENTS)
    run_event(world, "workflow", "wf_" + "e" * 32, "run.run.failed")
    [row] = await read_all(world)
    assert row[2:] == ("run.run.failed", "wf_" + "e" * 32, None, None)


class _Runs:
    """M9's ``get_run``, planted: the run as a non-test agent run, so ``record_test_run`` records
    nothing and the job ends ``done``; every id asked for is kept."""

    def __init__(self) -> None:
        self.asked: list[str] = []

    async def get_run(self, ctx: TenantContext, run_id: str) -> Run:
        self.asked.append(run_id)
        now = datetime.now(UTC).isoformat()
        return Run.model_validate(
            {
                "id": run_id,
                "kind": "agent",
                "definition": {"kind": "agent", "id": "agt_" + "a" * 32, "version": 1},
                "status": "succeeded",
                "status_reason": None,
                "failed_step": None,
                "limit_hit": None,
                "parent_run_id": None,
                "root_run_id": run_id,
                "awaited": True,
                "trigger": None,
                "started_by": {"kind": "system", "id": "planted"},
                "test": False,
                "summary_only": False,
                "long_lived": False,
                "untrusted_input_seen": False,
                "input": {},
                "output": {"answer": "ok"},
                "data_kept": True,
                "started_at": now,
                "ended_at": now,
            }
        )


async def test_the_production_worker_queues_m06_on_an_agent_runs_end(world: World) -> None:
    """``build_worker`` with nothing planted but ``get_run``: M6's consumer is subscribed, one
    ``m06`` job is queued for the agent run's end and asks M9 for exactly that run, and a
    workflow's run end queues none for M6."""
    install_m09(world, M09_READ_RUN_EVENTS_0003U)
    runs = _Runs()
    worker, clients = build_worker(
        world.engine,
        SecretStr(WORKER_TOKEN),
        "http://api-internal.test:9000",
        internal_transport=world.transport,
        runs=runs,
    )
    try:
        assert "m06" in {d.consumer for d in worker.dispatches}
        ended = run_event(world, "agent", "agt_" + "a" * 32, "run.run.succeeded")
        run_event(world, "workflow", "wf_" + "e" * 32, "run.run.succeeded")
        await worker.drain()
        assert runs.asked == ["run_" + ended.hex]
        jobs = world.su.execute(
            "SELECT state FROM oaf.jobs WHERE kind = 'event' AND consumer = 'm06'"
        ).fetchall()
        assert [j[0] for j in jobs] == ["done"]
    finally:
        for client in clients:
            await client.aclose()
