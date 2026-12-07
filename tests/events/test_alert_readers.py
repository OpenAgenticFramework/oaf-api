# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M9's and M11's readers raise M13's alerts end to end (oaf-orchestrator#51, oaf-triggers#16).

The production worker (``build_worker``, unchanged by these tests) reads M9's ``run.run.failed``
through ``m09_orchestrator.read_run_events`` and M11's ``trigger.watcher.stopped`` through
``m11_triggers.read_outbox``, queues each job through that module's own ``enqueue_event_job`` and
M1's A92, and raises the alert under a real job credential; the mail is read back from M13's
queue.

**What is real and what is not.** oaf-api ships none of another repository's SQL and its test
database holds neither module's schema (oaf-api#192), so this file installs the two schemas'
**definers exactly as their migrations write them** -- the text below is copied from
``0003i_run_events_reader`` and ``0004_watcher_alert_reader``, and each installed body is checked
against the digest oaf-api's guard publishes for that revision, so a copy that drifted fails here
-- owned by the real owner roles, granted as those migrations grant them. Their tables are
reduced to the columns the definers read. Everything else is production: the roles, A92 and its
M1 grant (``m01_identity/0034``), the worker, M13's consumers, the job credential, M1 and M13 on
the internal listener.
"""

import json
import uuid
from typing import Any

import psycopg
import pytest
from oaf_kernel.ids import to_uuid

from oaf_api.db.guard.migration_text import EXTERNAL_DIR, body_digest
from tests.events.conftest import World

pytestmark = pytest.mark.usefixtures("install")

WORKFLOW = "wf_" + "e" * 32

M09_READ_RUN_EVENTS = """
CREATE FUNCTION m09_orchestrator.read_run_events(p_after bigint, p_limit integer)
RETURNS TABLE (xact bigint, event_id uuid, event_type text, subject_id text)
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
                THEN r.definition_id END
      FROM m09_orchestrator.run_events e
      LEFT JOIN m09_orchestrator.runs r ON r.tenant_id = e.tenant_id AND r.id = e.run_id
     WHERE e.xact > after_xact AND e.xact <= last_xact
     ORDER BY e.xact, e.tenant_id, e.run_id, e.seq;
END
$read_run_events$"""

M09_ENQUEUE_EVENT_JOB = """
CREATE FUNCTION m09_orchestrator.enqueue_event_job(p_event uuid, p_consumer text)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $enqueue_event_job$
DECLARE
  event_tenant uuid;
BEGIN
  IF session_user <> 'oaf_worker' THEN
    RAISE EXCEPTION 'enqueue_event_job: the module event worker only' USING ERRCODE = '42501';
  END IF;
  BEGIN
    SELECT e.tenant_id INTO STRICT event_tenant
      FROM m09_orchestrator.run_events e WHERE e.id = p_event;
  EXCEPTION
    WHEN no_data_found THEN
      RAISE EXCEPTION 'enqueue_event_job: no such event' USING ERRCODE = 'P0002';
    WHEN too_many_rows THEN
      RAISE EXCEPTION 'enqueue_event_job: that event id is not unique' USING ERRCODE = '42501';
  END;
  RETURN oaf.enqueue_event_job_row(event_tenant, p_consumer, p_event);
END
$enqueue_event_job$"""

M11_READ_OUTBOX = """CREATE FUNCTION m11_triggers.read_outbox(p_after bigint, p_limit integer)
RETURNS TABLE (seq bigint, event_id uuid, event_type text, subject_id text, xact bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $read_outbox$
DECLARE
  horizon xid8 := LEAST(pg_snapshot_xmin(pg_current_snapshot()), pg_current_xact_id_if_assigned());
  after_xact xid8 := GREATEST(COALESCE(p_after, 0), 0)::text::xid8;
  last_xact xid8;
BEGIN
  IF session_user <> 'oaf_worker' THEN
    RAISE EXCEPTION 'read_outbox: the module event worker only' USING ERRCODE = '42501';
  END IF;
  SELECT max(e.xact) INTO last_xact
    FROM (SELECT o.xact FROM m11_triggers.outbox o
           WHERE o.xact > after_xact AND o.xact < horizon
           ORDER BY o.xact, o.seq
           LIMIT LEAST(GREATEST(COALESCE(p_limit, 100), 1), 1000)) e;
  RETURN QUERY
    SELECT o.seq, o.id, o.type,
           CASE WHEN o.type = 'trigger.watcher.stopped'
                THEN 'trg_' || replace(o.trigger_id::text, '-', '') END,
           o.xact::text::bigint
      FROM m11_triggers.outbox o
     WHERE o.xact > after_xact AND o.xact <= last_xact
     ORDER BY o.xact, o.seq;
END
$read_outbox$"""

M11_ENQUEUE_EVENT_JOB = """CREATE FUNCTION m11_triggers.enqueue_event_job(p_event uuid,
    p_consumer text)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $enqueue_event_job$
DECLARE
  event_tenant uuid;
BEGIN
  IF session_user <> 'oaf_worker' THEN
    RAISE EXCEPTION 'enqueue_event_job: the module event worker only' USING ERRCODE = '42501';
  END IF;
  SELECT o.tenant_id INTO event_tenant FROM m11_triggers.outbox o WHERE o.id = p_event;
  IF event_tenant IS NULL THEN
    RAISE EXCEPTION 'enqueue_event_job: no such event' USING ERRCODE = 'P0002';
  END IF;
  RETURN oaf.enqueue_event_job_row(event_tenant, p_consumer, p_event);
END
$enqueue_event_job$"""

# The tables, reduced to the columns those definers read, and the grants their migrations make.
M09_SCHEMA = (
    "CREATE SCHEMA m09_orchestrator",
    "CREATE TABLE m09_orchestrator.runs (tenant_id uuid NOT NULL, id uuid NOT NULL, "
    "definition_kind text NOT NULL, definition_id text NOT NULL, input jsonb, "
    "PRIMARY KEY (tenant_id, id))",
    "CREATE TABLE m09_orchestrator.run_events (tenant_id uuid NOT NULL, run_id uuid NOT NULL, "
    "seq bigint NOT NULL, id uuid NOT NULL, type text NOT NULL, payload jsonb NOT NULL, "
    "xact xid8 NOT NULL DEFAULT pg_current_xact_id(), PRIMARY KEY (tenant_id, run_id, seq))",
    "GRANT USAGE ON SCHEMA m09_orchestrator TO oaf_app, oaf_worker, "
    "m09_orchestrator_run_events_reader, m09_orchestrator_event_jobs",
    "GRANT SELECT (tenant_id, run_id, seq, id, type, xact) ON m09_orchestrator.run_events "
    "TO m09_orchestrator_run_events_reader",
    "GRANT SELECT (tenant_id, id, definition_kind, definition_id) ON m09_orchestrator.runs "
    "TO m09_orchestrator_run_events_reader",
    "GRANT SELECT (tenant_id, id) ON m09_orchestrator.run_events TO m09_orchestrator_event_jobs",
    M09_READ_RUN_EVENTS,
    M09_ENQUEUE_EVENT_JOB,
    "ALTER FUNCTION m09_orchestrator.read_run_events(bigint, integer) "
    "OWNER TO m09_orchestrator_run_events_reader",
    "ALTER FUNCTION m09_orchestrator.enqueue_event_job(uuid, text) "
    "OWNER TO m09_orchestrator_event_jobs",
    "REVOKE EXECUTE ON FUNCTION m09_orchestrator.read_run_events(bigint, integer) FROM PUBLIC",
    "REVOKE EXECUTE ON FUNCTION m09_orchestrator.enqueue_event_job(uuid, text) FROM PUBLIC",
    "GRANT EXECUTE ON FUNCTION m09_orchestrator.read_run_events(bigint, integer) TO oaf_worker",
    "GRANT EXECUTE ON FUNCTION m09_orchestrator.enqueue_event_job(uuid, text) TO oaf_worker",
)
M11_SCHEMA = (
    "CREATE SCHEMA m11_triggers",
    "CREATE TABLE m11_triggers.outbox (seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, "
    "id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(), tenant_id uuid NOT NULL, "
    "trigger_id uuid NOT NULL, type text NOT NULL, payload jsonb NOT NULL, "
    "xact xid8 NOT NULL DEFAULT pg_current_xact_id())",
    "GRANT USAGE ON SCHEMA m11_triggers TO oaf_app, oaf_worker, m11_triggers_outbox_reader, "
    "m11_triggers_event_jobs",
    "GRANT SELECT ON m11_triggers.outbox TO m11_triggers_outbox_reader",
    "GRANT SELECT (id, tenant_id) ON m11_triggers.outbox TO m11_triggers_event_jobs",
    M11_READ_OUTBOX,
    M11_ENQUEUE_EVENT_JOB,
    "ALTER FUNCTION m11_triggers.read_outbox(bigint, integer) OWNER TO m11_triggers_outbox_reader",
    "ALTER FUNCTION m11_triggers.enqueue_event_job(uuid, text) OWNER TO m11_triggers_event_jobs",
    "REVOKE EXECUTE ON FUNCTION m11_triggers.read_outbox(bigint, integer) FROM PUBLIC",
    "REVOKE EXECUTE ON FUNCTION m11_triggers.enqueue_event_job(uuid, text) FROM PUBLIC",
    "GRANT EXECUTE ON FUNCTION m11_triggers.read_outbox(bigint, integer) TO oaf_app, oaf_worker",
    "GRANT EXECUTE ON FUNCTION m11_triggers.enqueue_event_job(uuid, text) TO oaf_worker",
)

#: Each installed definer, the revision whose published digest it must match, and its signature
#: as the chain artefact files it.
PUBLISHED = (
    (
        "m09_orchestrator",
        "0003i_run_events_reader",
        "m09_orchestrator.read_run_events(bigint,integer)",
    ),
    (
        "m09_orchestrator",
        "0003i_run_events_reader",
        "m09_orchestrator.enqueue_event_job(uuid,text)",
    ),
    ("m11_triggers", "0004_watcher_alert_reader", "m11_triggers.read_outbox(bigint,integer)"),
    ("m11_triggers", "0004_watcher_alert_reader", "m11_triggers.enqueue_event_job(uuid,text)"),
)


def install_modules(world: World) -> None:
    for statement in (*M09_SCHEMA, *M11_SCHEMA):
        world.su.execute(statement)
    world.su.commit()


def rule(world: World, condition: str, roles: list[str]) -> None:
    world.su.execute(
        "INSERT INTO m13_observability.alert_rules (tenant_id, condition, channel, target) "
        "VALUES (%s, %s, 'email', %s)",
        (to_uuid(world.publisher, "ten"), condition, roles),
    )
    world.su.commit()


def failed_run(world: World, kind: str, definition_id: str) -> uuid.UUID:
    """A failed run's row and its terminal event, as M9 writes them: the payload names the run and
    a reason, and not the definition."""
    tenant, run, event = to_uuid(world.publisher, "ten"), uuid.uuid4(), uuid.uuid4()
    world.su.execute(
        "INSERT INTO m09_orchestrator.runs (tenant_id, id, definition_kind, definition_id, input) "
        'VALUES (%s, %s, %s, %s, \'{"secret": "not read"}\')',
        (tenant, run, kind, definition_id),
    )
    world.su.execute(
        "INSERT INTO m09_orchestrator.run_events (tenant_id, run_id, seq, id, type, payload) "
        "VALUES (%s, %s, 1, %s, 'run.run.failed', jsonb_build_object('run_id', %s::text, "
        "'reason', 'box_lost'))",
        (tenant, run, event, str(run)),
    )
    world.su.commit()
    return event


def stopped_watcher(world: World, trigger: uuid.UUID) -> uuid.UUID:
    row = world.su.execute(
        "INSERT INTO m11_triggers.outbox (tenant_id, trigger_id, type, payload) "
        "VALUES (%s, %s, 'trigger.watcher.stopped', jsonb_build_object('reason', 'failing')) "
        "RETURNING id",
        (to_uuid(world.publisher, "ten"), trigger),
    ).fetchone()
    world.su.commit()
    assert row is not None
    return uuid.UUID(str(row[0]))


def alerts(world: World) -> list[tuple[Any, ...]]:
    return [
        tuple(r)
        for r in world.su.execute(
            "SELECT condition, subject_kind, subject_id, times_raised "
            "FROM m13_observability.alerts ORDER BY condition"
        ).fetchall()
    ]


def test_the_installed_definers_are_the_published_ones(world: World) -> None:
    """The copies above, as installed, against the digests the guard publishes for the module
    revisions that write them: a drifted copy, or a revision regenerated without this file,
    fails."""
    install_modules(world)
    for module, revision, signature in PUBLISHED:
        artefact = json.loads((EXTERNAL_DIR / f"{module}.json").read_text())
        published = artefact["revisions"][revision]["definers"][signature]["body_digest"]
        row = world.su.execute(
            "SELECT prosrc FROM pg_proc WHERE oid = %s::regprocedure", (signature,)
        ).fetchone()
        assert row is not None, signature
        assert body_digest(row[0]) == published, signature


async def test_a_failed_workflow_run_raises_workflow_failed_end_to_end(world: World) -> None:
    """The production worker, subscribed to M9's real reader: one alert for the workflow's
    failed run, mailed to the publisher's owners, and nothing for an agent's failed run."""
    install_modules(world)
    rule(world, "workflow_failed", ["owner"])
    failed_run(world, "agent", "agt_" + "f" * 32)
    failed_run(world, "workflow", WORKFLOW)
    assert await world.worker.drain() == 2
    assert alerts(world) == [("workflow_failed", "workflow", WORKFLOW, 1)]
    assert [s for s, _, _ in world.event_jobs()] == ["done", "done"]
    mailed = world.email_outbox(template="alert")
    assert len(mailed) == 2  # the publisher's two owners
    assert all(WORKFLOW in body for _, body in world.email_bodies(template="alert").values())
    # A second pass reads nothing new and sends nothing.
    assert await world.worker.drain() == 0
    assert len(world.email_outbox(template="alert")) == 2


async def test_a_stopped_watcher_raises_watcher_stopped_end_to_end(world: World) -> None:
    install_modules(world)
    rule(world, "watcher_stopped", ["admin"])
    trigger = uuid.uuid4()
    stopped_watcher(world, trigger)
    assert await world.worker.drain() == 1
    assert alerts(world) == [("watcher_stopped", "watcher", "trg_" + trigger.hex, 1)]
    mailed = world.email_outbox(template="alert")
    assert sorted(m.to for m in mailed) == sorted(world.admins)
    assert {m.to: m.language for m in mailed}[world.spanish] == "es"
    assert world.event_jobs() == [("done", 1, None)]


async def test_both_emitters_in_one_pass(world: World) -> None:
    install_modules(world)
    rule(world, "workflow_failed", ["owner"])
    rule(world, "watcher_stopped", ["admin"])
    failed_run(world, "workflow", WORKFLOW)
    trigger = uuid.uuid4()
    stopped_watcher(world, trigger)
    assert await world.worker.drain() == 2
    assert alerts(world) == [
        ("watcher_stopped", "watcher", "trg_" + trigger.hex, 1),
        ("workflow_failed", "workflow", WORKFLOW, 1),
    ]


@pytest.mark.parametrize(
    "query",
    [
        "SELECT * FROM m09_orchestrator.read_run_events(0, 10)",
        "SELECT m09_orchestrator.enqueue_event_job(gen_random_uuid(), 'm13')",
        "SELECT * FROM m11_triggers.read_outbox(0, 10)",
        "SELECT m11_triggers.enqueue_event_job(gen_random_uuid(), 'm13')",
    ],
)
async def test_the_tenant_login_is_refused_every_reader_and_event_job(
    world: World, query: str
) -> None:
    """``oaf_app`` answers tenants' requests. M11's reader keeps the grant its 0002 made, so the
    refusal there is the body's own gate; the other three it may not execute at all."""
    install_modules(world)
    failed_run(world, "workflow", WORKFLOW)
    stopped_watcher(world, uuid.uuid4())
    with psycopg.connect(world.h.install.url("oaf_app", world.h.database)) as app:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            app.execute(query)
