# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Secret assignments, release 2 (OpenAgenticFramework#671 slice 1c), through the real HTTP app
(``create_app``): the routes a person's browser calls, over the real M1, M3, M5, M6, M8 and M13.

What the kernel suite cannot reach, because its target read is planted: here the agent and the
workflow are made through ``createAgent`` and ``createWorkflow``, the read is M6's and M8's own,
and whether the caller may edit the target is M1's ``agent.edit`` / ``workflow.edit`` on rows M1
recorded, widened by a real ``setResourceAccess`` share. And the key posted at create is in no
answer, no log record and no audit row.
"""

import logging
from collections.abc import AsyncIterator, Callable, Coroutine
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Any

import httpx2 as httpx
import pytest
from oaf_kernel.ids import to_uuid
from oaf_kernel.testing.m08_workflows import graph
from pydantic import SecretStr

from oaf_api.app import create_app
from tests.m05.allowlist import leaked
from tests.m05.harness import RealConnectionsHarness

KEY = "wk_plantedAssignRoutesKey0123456789abcdefQZ"
Call = Callable[..., Coroutine[Any, Any, httpx.Response]]


@asynccontextmanager
async def _app(
    harness: RealConnectionsHarness, texts: list[str]
) -> AsyncIterator[Callable[[SecretStr], Call]]:
    """The real app, and a caller per bearer that keeps every answer's text and headers."""
    app = create_app(harness.app_settings(), forwards=False)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as c:

            def as_(bearer: SecretStr) -> Call:
                headers = {"Authorization": f"Bearer {bearer.get_secret_value()}"}

                async def call(method: str, path: str, body: Any = None) -> httpx.Response:
                    reply = await c.request(method, path, headers=headers, json=body)
                    texts.append(reply.text)
                    texts.extend(f"{k}: {v}" for k, v in reply.headers.items())
                    return reply

                return call

            yield as_


def _code(reply: httpx.Response) -> tuple[int, str]:
    return reply.status_code, reply.json()["error"]["code"]


def _key_body(**extra: Any) -> dict[str, Any]:
    return {
        "name": "Weather key",
        "kind": "http_api_key",
        "secret": {"api_key": KEY},
        "settings": {"base_url": "https://api.weather.example"},
        **extra,
    }


async def _agent(call: Call, name: str) -> str:
    made = await call("POST", "/v1/agents", {"name": name, "specialisation": "coding"})
    assert made.status_code == 201, made.text
    return str(made.json()["id"])


async def _workflow(call: Call, name: str) -> str:
    body = {"name": name, "graph": graph(["trigger.workflow:entry"]).model_dump(mode="json")}
    made = await call("POST", "/v1/workflows", body)
    assert made.status_code == 201, made.text
    return str(made.json()["id"])


async def test_a_person_assigns_a_key_to_an_agent_and_a_workflow_over_http(
    harness: RealConnectionsHarness, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    texts: list[str] = []
    ana_bearer = await harness.session_bearer("t1", "builder")
    ana = (await harness.m01.resolve_bearer(ana_bearer)).actor.id
    bo_bearer = await harness.session_bearer("t1", "builder")
    async with _app(harness, texts) as as_:
        ana_call, bo_call = as_(ana_bearer), as_(bo_bearer)
        agent = await _agent(ana_call, "Forecaster")
        flow = await _workflow(ana_call, "Morning report")
        theirs = await _agent(bo_call, "Bo's agent")

        # Created restricted, assigned in the same request, and answered through the creator's
        # own view: they may assign it.
        made = await ana_call(
            "POST",
            "/v1/connections",
            _key_body(
                assign_to=[
                    {"target_kind": "agent", "target_id": agent},
                    {"target_kind": "agent", "target_id": agent},  # a repeat is one assignment
                ]
            ),
        )
        assert made.status_code == 201, made.text
        conn = made.json()
        assert (conn["assignment_required"], conn["may_assign"]) == (True, True)
        path = f"/v1/connections/{conn['id']}/assignments"
        listed = (await ana_call("GET", path)).json()["items"]
        assert [(a["target_kind"], a["target_id"], a["assigned_by"]) for a in listed] == [
            ("agent", agent, ana)
        ]

        # Assign the workflow; again, idempotently: the same answer, the instance kept.
        first = await ana_call("PUT", f"{path}/workflow/{flow}")
        again = await ana_call("PUT", f"{path}/workflow/{flow}")
        assert first.status_code == again.status_code == 200, first.text
        assert first.json() == again.json()
        assert (first.json()["target_id"], first.json()["assigned_by"]) == (flow, ana)
        on_target = (
            await ana_call(
                "GET", f"/v1/connection-assignments?target_kind=workflow&target_id={flow}"
            )
        ).json()["items"]
        assert [(t["connection"]["id"], t["assigned"], t["restricted"]) for t in on_target] == [
            (conn["id"], True, True)
        ]

        # Another builder may not read the connection: it is not there for them.
        assert _code(await bo_call("PUT", f"{path}/agent/{theirs}")) == (
            404,
            "connection.not_found",
        )
        assert _code(await bo_call("DELETE", f"{path}/agent/{agent}")) == (
            404,
            "connection.not_found",
        )
        # Their agent, which Ana may not read: not found, and the same for one that does not exist.
        for target in (theirs, "agt_00000000000000000000000000000000"):
            assert _code(await ana_call("PUT", f"{path}/agent/{target}")) == (
                404,
                "connection.assign_target_not_found",
            )
        # Shared to read only (M1's real share): an agent never published is not found to a
        # person who may not see its draft.
        shared = await bo_call(
            "PUT",
            f"/v1/access/agent/{theirs}",
            {"shares": [{"user_id": ana, "actions": ["agent.read"]}]},
        )
        assert shared.status_code == 200, shared.text
        assert _code(await ana_call("PUT", f"{path}/agent/{theirs}")) == (
            404,
            "connection.assign_target_not_found",
        )
        # Shared to read and test, not to edit: Ana sees it and may not assign to it.
        shared = await bo_call(
            "PUT",
            f"/v1/access/agent/{theirs}",
            {"shares": [{"user_id": ana, "actions": ["agent.read", "agent.test"]}]},
        )
        assert shared.status_code == 200, shared.text
        assert _code(await ana_call("PUT", f"{path}/agent/{theirs}")) == (
            403,
            "connection.assign_forbidden",
        )
        # And to edit: now she may.
        await bo_call(
            "PUT",
            f"/v1/access/agent/{theirs}",
            {"shares": [{"user_id": ana, "actions": ["agent.read", "agent.edit"]}]},
        )
        assert (await ana_call("PUT", f"{path}/agent/{theirs}")).status_code == 200

        # Remove the workflow: 204, idempotent, and only it goes.
        for _ in range(2):
            removed = await ana_call("DELETE", f"{path}/workflow/{flow}")
            assert removed.status_code == 204 and removed.content == b""
        listed = (await ana_call("GET", path)).json()["items"]
        assert sorted(a["target_id"] for a in listed) == sorted([agent, theirs])

        # Bounds and kinds of the create.
        too_many = [{"target_kind": "agent", "target_id": agent}] * 21
        assert _code(await ana_call("POST", "/v1/connections", _key_body(assign_to=too_many))) == (
            422,
            "request.validation",
        )
        mail = {
            "name": "Mailbox",
            "kind": "imap_smtp",
            "secret": {"username": "me@mail.example", "password": KEY},
            "settings": {"imap_host": "imap.mail.example", "smtp_host": "smtp.mail.example"},
            "assign_to": [{"target_kind": "agent", "target_id": agent}],
        }
        assert _code(await ana_call("POST", "/v1/connections", mail)) == (
            409,
            "connection.not_restricted",
        )

    # The key went in once, at create, and came back in no answer, log record or audit row.
    assert not leaked(KEY, texts), "an answer carried the key"
    assert not leaked(KEY, [r.getMessage() for r in caplog.records]), "a log record carried it"
    rows = harness.all_audit_rows(harness.m01.tenant("t1"))
    assert [a for a, _ in rows if a.startswith("connection.") and "assign" in a] == [
        "connection.assign",
        "connection.assign",
        "connection.assign",
        "connection.unassign",
    ]
    assert not leaked(KEY, [text for _, text in rows])


async def test_an_api_key_may_create_a_key_but_never_assign_one_over_http(
    harness: RealConnectionsHarness,
) -> None:
    """Owner decision 5 (29 Nov) and 2 (2 Dec): a key creates a restricted connection assigned to
    nothing, may not assign at create or after, and is that connection's creator, so its own
    person may not assign it either; an admin's session may."""
    texts: list[str] = []
    owner_bearer = await harness.session_bearer("t1", "admin")
    owner = await harness.m01.resolve_bearer(owner_bearer)
    _, key_bearer = await harness.m01.create_api_key(
        owner, "admin", harness.m01.now() + timedelta(days=1)
    )
    admin_bearer = await harness.session_bearer("t1", "admin")
    async with _app(harness, texts) as as_:
        key_call, owner_call, admin_call = as_(key_bearer), as_(owner_bearer), as_(admin_bearer)
        agent = await _agent(owner_call, "Forecaster")
        target = [{"target_kind": "agent", "target_id": agent}]
        assert _code(await key_call("POST", "/v1/connections", _key_body(assign_to=target))) == (
            403,
            "auth.credential_kind_not_accepted",
        )
        made = await key_call("POST", "/v1/connections", _key_body())
        assert made.status_code == 201, made.text
        conn = made.json()
        assert (conn["assignment_required"], conn["may_assign"]) == (True, False)
        path = f"/v1/connections/{conn['id']}/assignments/agent/{agent}"
        assert _code(await key_call("PUT", path)) == (403, "auth.credential_kind_not_accepted")
        assert _code(await key_call("DELETE", path)) == (403, "auth.credential_kind_not_accepted")
        # The admin's session is the person; both are admins, and the creator is the key, so the
        # person assigns as an admin. Neither session is the creator.
        viewed = (await admin_call("GET", f"/v1/connections/{conn['id']}")).json()
        assert viewed["may_assign"] is True
        assert (await admin_call("PUT", path)).status_code == 200
        assert (await owner_call("DELETE", path)).status_code == 204
    assert not leaked(KEY, texts)


async def test_get_connection_names_what_uses_it_that_the_caller_may_read_over_http(
    harness: RealConnectionsHarness,
) -> None:
    """oaf-ui#138: ``getConnection``'s ``used_by`` lists the agents and workflows whose draft or
    live version names the connection, read by M6 and M8 themselves, less what the caller may not
    read, which it only counts (``hidden``, no id or name); a real ``setResourceAccess`` share
    brings one in. Another workspace's agent naming the same id is neither listed nor counted.
    ``listConnections`` rows carry none.
    The names are planted by the superuser: what a draft may name is M6's and M8's subject."""
    texts: list[str] = []
    ana_bearer = await harness.session_bearer("t1", "builder")
    ana = (await harness.m01.resolve_bearer(ana_bearer)).actor.id
    bo_bearer = await harness.session_bearer("t1", "builder")
    async with _app(harness, texts) as as_:
        ana_call, bo_call = as_(ana_bearer), as_(bo_bearer)
        agent = await _agent(ana_call, "Forecaster")
        idle = await _agent(ana_call, "Idle")
        flow = await _workflow(ana_call, "Morning report")
        theirs = await _agent(bo_call, "Bo's agent")
        # Another workspace's agent: never listed, never counted.
        elsewhere = await _agent(as_(await harness.session_bearer("t2", "builder")), "Elsewhere")
        made = await ana_call("POST", "/v1/connections", _key_body())
        assert made.status_code == 201, made.text
        conn = made.json()["id"]
        path = f"/v1/connections/{conn}"

        empty = {"agents": [], "workflows": [], "hidden": 0}
        assert (await ana_call("GET", path)).json()["used_by"] == empty

        with harness.su.transaction():
            for named in (agent, theirs, elsewhere):
                harness.su.execute(
                    "UPDATE m06_agents.agents "
                    "SET bound_connection_ids = jsonb_build_array(%s::text) WHERE id = %s",
                    (conn, to_uuid(named, "agt")),
                )
            harness.su.execute(
                "UPDATE m08_workflows.workflows SET graph = jsonb_set(graph, "
                "'{nodes,0,settings}', jsonb_build_object('connection_id', %s::text)) "
                "WHERE id = %s",
                (conn, to_uuid(flow, "wf")),
            )

        read = await ana_call("GET", path)
        assert read.status_code == 200, read.text
        assert read.json()["used_by"] == {
            "agents": [{"id": agent, "name": "Forecaster"}],
            "workflows": [{"id": flow, "name": "Morning report"}],
            "hidden": 1,
        }
        # Bo's agent is only counted: no id, no name.
        assert idle not in read.text and theirs not in read.text and "Bo's agent" not in read.text

        # Bo's agent names it too, in its draft only (never published). Shared to read only,
        # Ana may not see the draft: the agent is neither listed nor counted, as its draft
        # tells her nothing.
        shared = await bo_call(
            "PUT",
            f"/v1/access/agent/{theirs}",
            {"shares": [{"user_id": ana, "actions": ["agent.read"]}]},
        )
        assert shared.status_code == 200, shared.text
        read = await ana_call("GET", path)
        assert [a["id"] for a in read.json()["used_by"]["agents"]] == [agent]
        assert read.json()["used_by"]["hidden"] == 0
        assert theirs not in read.text and "Bo's agent" not in read.text
        # Shared to read and test, Ana may see the draft, and so sees it.
        shared = await bo_call(
            "PUT",
            f"/v1/access/agent/{theirs}",
            {"shares": [{"user_id": ana, "actions": ["agent.read", "agent.test"]}]},
        )
        assert shared.status_code == 200, shared.text
        used_by = (await ana_call("GET", path)).json()["used_by"]
        assert [a["id"] for a in used_by["agents"]] == [agent, theirs]
        assert used_by["hidden"] == 0

        # A deleted agent uses nothing.
        assert (await ana_call("DELETE", f"/v1/agents/{agent}")).status_code == 204
        used_by = (await ana_call("GET", path)).json()["used_by"]
        assert ([a["id"] for a in used_by["agents"]], used_by["hidden"]) == ([theirs], 0)

        listed = (await ana_call("GET", "/v1/connections")).json()["items"]
        assert [c["used_by"] for c in listed if c["id"] == conn] == [None]


async def test_used_by_reads_the_git_setting_the_live_versions_and_hidden_workflows_over_http(
    harness: RealConnectionsHarness,
) -> None:
    """oaf-ui#138, the branches the test above leaves out: an agent draft's ``git`` engine
    setting, an agent's and a workflow's live version (the draft naming nothing), a workflow the
    caller may not read (only counted), and a deleted workflow (never listed or counted).
    The versions are planted by the superuser: what a version binds is M6's and M8's subject."""
    texts: list[str] = []
    ana_bearer = await harness.session_bearer("t1", "builder")
    bo_bearer = await harness.session_bearer("t1", "builder")
    async with _app(harness, texts) as as_:
        ana_call, bo_call = as_(ana_bearer), as_(bo_bearer)
        made = await ana_call("POST", "/v1/connections", _key_body())
        assert made.status_code == 201, made.text
        conn = made.json()["id"]
        path = f"/v1/connections/{conn}"
        git_agent = await _agent(ana_call, "Git agent")
        live_agent = await _agent(ana_call, "Live agent")
        draft_flow = await _workflow(ana_call, "Draft flow")
        live_flow = await _workflow(ana_call, "Live flow")
        their_flow = await _workflow(bo_call, "Bo's flow")

        with harness.su.transaction():
            harness.su.execute(
                "UPDATE m06_agents.agents SET engine_settings = jsonb_build_object('git', "
                "jsonb_build_object('connection_id', %s::text, 'base_ref', 'main')) WHERE id = %s",
                (conn, to_uuid(git_agent, "agt")),
            )
            harness.su.execute(
                "INSERT INTO m06_agents.agent_versions (tenant_id, agent_id, version, "
                "definition, created_by) SELECT tenant_id, id, 1, "
                "jsonb_build_object('bound_connection_ids', jsonb_build_array(%s::text)), "
                "created_by FROM m06_agents.agents WHERE id = %s",
                (conn, to_uuid(live_agent, "agt")),
            )
            harness.su.execute(
                "UPDATE m06_agents.agents SET state = 'published', current_version = 1 "
                "WHERE id = %s",
                (to_uuid(live_agent, "agt"),),
            )
            harness.su.execute(
                "INSERT INTO m08_workflows.workflow_versions (tenant_id, workflow_id, version, "
                "frozen, published_by) SELECT tenant_id, id, 1, "
                "jsonb_build_object('bound_connections', jsonb_build_array(%s::text)), "
                "created_by FROM m08_workflows.workflows WHERE id = %s",
                (conn, to_uuid(live_flow, "wf")),
            )
            harness.su.execute(
                "UPDATE m08_workflows.workflows SET state = 'published', current_version = 1 "
                "WHERE id = %s",
                (to_uuid(live_flow, "wf"),),
            )
            for named in (draft_flow, their_flow):
                harness.su.execute(
                    "UPDATE m08_workflows.workflows SET graph = jsonb_set(graph, "
                    "'{nodes,0,settings}', jsonb_build_object('connection_id', %s::text)) "
                    "WHERE id = %s",
                    (conn, to_uuid(named, "wf")),
                )

        read = await ana_call("GET", path)
        assert read.status_code == 200, read.text
        assert read.json()["used_by"] == {
            "agents": [
                {"id": git_agent, "name": "Git agent"},
                {"id": live_agent, "name": "Live agent"},
            ],
            "workflows": [
                {"id": draft_flow, "name": "Draft flow"},
                {"id": live_flow, "name": "Live flow"},
            ],
            "hidden": 1,
        }
        # Bo's workflow is only counted: no id, no name.
        assert their_flow not in read.text and "Bo's flow" not in read.text

        # A deleted workflow uses nothing, even when the caller may not read it.
        assert (await bo_call("DELETE", f"/v1/workflows/{their_flow}")).status_code == 204
        assert (await ana_call("DELETE", f"/v1/workflows/{draft_flow}")).status_code == 204
        used_by = (await ana_call("GET", path)).json()["used_by"]
        assert ([w["id"] for w in used_by["workflows"]], used_by["hidden"]) == ([live_flow], 0)
