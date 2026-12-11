# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M17's twelve routes over a real database (contract M17 section 3, oaf-api#18).

The operator check is the database's own, so a route that admits a caller here admits the same
caller Task 22's ``require_operator`` will. The routes are mounted without the gateway: this file
is about the operations, and the gateway's own gate -- the CORS and auth-origin check that reads
``get_public_origins`` -- is asserted in ``tests/test_cors.py`` and ``tests/m01/test_sessions.py``.
"""

import asyncio
import hashlib
import json
from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any

import httpx2 as httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION
from oaf_kernel.contracts.m10_runner import RunningImages, RunningImagesQuery, RunningService
from oaf_kernel.errors import ApiError, install_error_handler
from pydantic import SecretStr

from oaf_api.m17_setup.routes import (
    FirstAdminCreated,
    LatestRelease,
    NoProviderTests,
    NoReleaseFeed,
    SetupHooksNotBuilt,
    setup_router,
)
from oaf_api.m17_setup.runner_check import RunnerCheckOverM10
from oaf_api.m17_setup.service import Deployment, PostgresSetup, maintenance_id
from tests.m17.harness import API_ORIGIN, DEPLOYMENT, LINK, UI_ORIGIN, World

PASSWORD = "planted-password-1"


def _app(world: World, caller: TenantContext | None = None) -> FastAPI:
    """The one wiring, which ``World`` owns so the end-to-end read in
    ``test_upgrade_check_db.py`` serves the same routes this file drives."""
    return world.app(caller)


async def _client(app: FastAPI) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://api.test")


@pytest.fixture
async def operator(world: World) -> AsyncIterator[httpx.AsyncClient]:
    """The installation operator's own session, as every route but the first-run pair needs."""
    async with await _client(_app(world, world.operator())) as http:
        yield http


@pytest.fixture
async def tenant_admin(world: World) -> AsyncIterator[httpx.AsyncClient]:
    """A signed-in user who is not the operator: every operator route must refuse them."""
    async with await _client(_app(world, world.plain())) as http:
        yield http


@pytest.fixture
async def anonymous(world: World) -> AsyncIterator[httpx.AsyncClient]:
    async with await _client(_app(world)) as http:
        yield http


def _first_admin_body(ui_origin: str = UI_ORIGIN) -> dict[str, Any]:
    return {
        "email": "op@example.com",
        "password": PASSWORD,
        "name": "Operator",
        "language": "en",
        "verifier_hash": hashlib.sha256(b"v-1").hexdigest(),
        "ui_origin": ui_origin,
    }


def _code(reply: httpx.Response) -> str | None:
    body = reply.json()
    return None if "error" not in body else str(body["error"]["code"])


# ------------------------------------------------------------------------------- the status route


async def test_the_status_route_needs_no_credential_and_names_nothing_private(
    anonymous: httpx.AsyncClient, world: World
) -> None:
    """The setup screen reads this before any credential exists, so it carries only the four
    fields of contract section 3 -- and the recorded origins, which hold no user or tenant."""
    world.issue_link()
    reply = await anonymous.get("/v1/setup")
    assert reply.status_code == 200
    body = reply.json()
    assert set(body) == {"open", "steps", "origins", "completed_at"}
    assert body["open"] is True and body["completed_at"] is None
    assert [row["step"] for row in body["steps"]] == [1, 2, 3, 4, 5, 6, 7]
    assert {row["state"] for row in body["steps"]} == {"pending"}
    # Nothing recorded yet is an empty pair, not this process's configuration: the status route
    # reports what has been **recorded**, and the effective origins are getPublicOrigins.
    assert body["origins"] == {"api_public_origin": "", "ui_origins": []}
    text = reply.text
    for planted in ("op@example.test", str(world.operator().tenant_id), "setup-link"):
        assert planted not in text, planted


# --------------------------------------------------------------------------------- the first run


async def test_the_first_admin_route_reads_the_link_from_the_authorization_header(
    anonymous: httpx.AsyncClient, world: World
) -> None:
    """``Authorization: Setup <token>`` and nothing else. A header that is absent, another scheme
    or empty is the same answer a wrong link gets: a caller guessing learns nothing from the
    shape of the refusal."""
    world.issue_link()
    for headers in (
        {},
        {"Authorization": "Bearer something"},
        {"Authorization": "Setup "},
        {"Authorization": "Setup wrong-link"},
        {"Authorization": LINK.get_secret_value()},
    ):
        reply = await anonymous.post("/v1/setup/admin", json=_first_admin_body(), headers=headers)
        assert (headers, reply.status_code, _code(reply)) == (
            headers,
            401,
            "setup.token_invalid",
        )
    # Nothing was written by any of them, and the link is untouched.
    assert world.recorded_origins() == (None, None)
    assert world.link_is_live()


async def test_the_first_admin_route_refuses_an_address_that_is_not_an_origin(
    anonymous: httpx.AsyncClient, world: World
) -> None:
    """Before anything else: the address is checked while the operator is typing it, so a mistake
    is a 400 naming the rule rather than a database refusal -- and the link is not spent."""
    world.issue_link()
    header = {"Authorization": f"Setup {LINK.get_secret_value()}"}
    for bad in (f"{UI_ORIGIN}/setup", "ui.example.com", "*", f"{UI_ORIGIN}/"):
        reply = await anonymous.post("/v1/setup/admin", json=_first_admin_body(bad), headers=header)
        assert (bad, reply.status_code, _code(reply)) == (bad, 400, "setup.origin_invalid")
    assert world.link_is_live()


async def test_both_first_run_routes_reach_the_hook_and_write_nothing_on_the_way(
    anonymous: httpx.AsyncClient, world: World
) -> None:
    """The route's own work, measured with the hook replaced by the named 503 stand-in.

    A131 and A132 exist (oaf-api#242) and ``create_app`` wires the real writers; this file wires
    ``SetupHooksNotBuilt``, so what it can assert is exactly what the **route** does: a valid link
    of the right purpose and a valid address reach the hook, and **nothing is written on the way**
    -- the link is still live and no origin was recorded. That is the property contract section 3
    depends on, because it is what makes a failure inside the transaction leave the link usable.
    The writers themselves are driven in both directions in tests/db/test_m17_first_admin.py and
    end to end through this router in tests/contract/test_m17_real.py.
    """
    world.issue_link()
    header = {"Authorization": f"Setup {LINK.get_secret_value()}"}
    reply = await anonymous.post("/v1/setup/admin", json=_first_admin_body(), headers=header)
    assert (reply.status_code, _code(reply)) == (503, "platform.unavailable")
    assert world.recorded_origins() == (None, None)
    assert world.link_is_live()
    # A recovery link, because the route now asks A135 and a first-run link is refused for this
    # operation before it reaches any hook -- which the next test is about.
    world.issue_link(purpose="recovery")
    recovery = await anonymous.post(
        "/v1/setup/recovery",
        json={"email": "op@example.com", "password": PASSWORD, "verifier_hash": "ab" * 32},
        headers=header,
    )
    assert (recovery.status_code, _code(recovery)) == (503, "platform.unavailable")
    assert world.link_is_live()


async def test_each_first_run_route_refuses_the_other_route_s_link(
    anonymous: httpx.AsyncClient, world: World
) -> None:
    """A33 ignores the purpose, so the route asks A135 (contract M17 section 2c).

    A recovery link -- printed after the finish, for the one operation that resets a password --
    must not create a first admin, and a first-run link must not reset one. Both are
    ``setup.token_invalid``, the same answer a wrong link gets, and neither reaches a hook: the
    stand-in wired here would answer 503 if either did.
    """
    header = {"Authorization": f"Setup {LINK.get_secret_value()}"}
    world.issue_link(purpose="recovery")
    refused = await anonymous.post("/v1/setup/admin", json=_first_admin_body(), headers=header)
    assert (refused.status_code, _code(refused)) == (401, "setup.token_invalid")
    world.issue_link(purpose="first_run")
    not_recovery = await anonymous.post(
        "/v1/setup/recovery",
        json={"email": "op@example.com", "password": PASSWORD, "verifier_hash": "ab" * 32},
        headers=header,
    )
    assert (not_recovery.status_code, _code(not_recovery)) == (401, "setup.token_invalid")
    assert world.link_is_live()


async def test_an_expired_link_is_refused_by_both_first_run_routes(
    anonymous: httpx.AsyncClient, world: World
) -> None:
    """24 hours (contract section 1). Read from the row at the moment of the call, so a link that
    was valid a minute ago is refused now and not when something notices."""
    world.issue_link()
    world.expire_the_link()
    header = {"Authorization": f"Setup {LINK.get_secret_value()}"}
    reply = await anonymous.post("/v1/setup/admin", json=_first_admin_body(), headers=header)
    assert (reply.status_code, _code(reply)) == (401, "setup.token_invalid")
    recovery = await anonymous.post(
        "/v1/setup/recovery",
        json={"email": "op@example.com", "password": PASSWORD, "verifier_hash": "ab" * 32},
        headers=header,
    )
    assert (recovery.status_code, _code(recovery)) == (401, "setup.token_invalid")


# ------------------------------------------------------------------------------------- the steps


async def test_a_step_is_recorded_only_for_the_operator(
    operator: httpx.AsyncClient, tenant_admin: httpx.AsyncClient, world: World
) -> None:
    refused = await tenant_admin.post("/v1/setup/steps/1", json={"state": "done"})
    assert (refused.status_code, _code(refused)) == (403, "auth.operator_required")
    assert world.steps()["1"] == "pending"
    done = await operator.post("/v1/setup/steps/1", json={"state": "done"})
    assert done.status_code == 200
    assert world.steps()["1"] == "done"


async def test_the_steps_keep_their_order_and_only_the_sign_in_step_is_skippable(
    operator: httpx.AsyncClient, world: World
) -> None:
    out_of_order = await operator.post("/v1/setup/steps/3", json={"state": "done"})
    assert (out_of_order.status_code, _code(out_of_order)) == (409, "setup.step_out_of_order")
    for step in (2, 3, 4, 6, 7):
        refused = await operator.post(f"/v1/setup/steps/{step}", json={"state": "skipped"})
        assert (step, _code(refused)) == (step, "setup.step_not_skippable")
    # A step that is not a step at all is refused by the path, before any of this.
    for step in (0, 8, 99):
        assert (
            await operator.post(f"/v1/setup/steps/{step}", json={"state": "done"})
        ).status_code == 422
    assert (await operator.post("/v1/setup/steps/1", json={"state": "nearly"})).status_code == 422


async def test_the_master_key_step_waits_for_the_backup_to_be_confirmed(
    operator: httpx.AsyncClient, world: World
) -> None:
    """Step 3's rule is M3's: completed when ``vault_health`` reports ``backup_confirmed``
    (contract section 3). The step is the screen's report that the operator has the key safe, so
    a step that completed before the upload would be the one answer this step must never give."""
    await world.through_step(2)
    created = await operator.post("/v1/setup/master-key", json={})
    assert created.status_code == 200, created.text
    key_id = created.json()["key_id"]
    assert key_id.startswith("mk-") and created.json()["backup_confirmed"] is False
    early = await operator.post("/v1/setup/steps/3", json={"state": "done"})
    assert (early.status_code, _code(early)) == (409, "setup.step_incomplete")
    assert world.steps()["3"] == "pending"
    await world.keys.confirm_the_backup(world.operator(), key_id)
    done = await operator.post("/v1/setup/steps/3", json={"state": "done"})
    assert done.status_code == 200
    assert world.steps()["3"] == "done"


async def test_the_master_key_is_created_once_and_only_after_the_first_two_steps(
    operator: httpx.AsyncClient, world: World
) -> None:
    """``createMasterKey`` answers the existing key while step 3 is not done -- normally the key
    ``createFirstAdmin`` made (ruling of 2026-11-05, oaf-api#242) -- and creates one only if none
    exists. Once step 3 is done it refuses with ``setup.master_key_exists`` (contract section 3)."""
    early = await operator.post("/v1/setup/master-key", json={})
    assert (early.status_code, _code(early)) == (409, "setup.step_out_of_order")
    await world.through_step(2)
    first = await operator.post("/v1/setup/master-key", json={})
    assert first.status_code == 200
    again = await operator.post("/v1/setup/master-key", json={})
    assert again.status_code == 200
    assert again.json()["key_id"] == first.json()["key_id"]
    await world.keys.confirm_the_backup(world.operator(), first.json()["key_id"])
    assert (await operator.post("/v1/setup/steps/3", json={"state": "done"})).status_code == 200
    done = await operator.post("/v1/setup/master-key", json={})
    assert (done.status_code, _code(done)) == (409, "setup.master_key_exists")


async def test_the_first_admin_route_makes_the_master_key_before_the_admin(
    anonymous: httpx.AsyncClient, world: World
) -> None:
    """The ruling of 2026-11-05 (oaf-api#242): ``createFirstAdmin`` makes the master key under the
    setup link before it reaches M1's writer -- here the 503 stand-in -- and a key failure fails the
    call before the writer is reached."""
    world.issue_link()
    header = {"Authorization": f"Setup {LINK.get_secret_value()}"}
    assert (await world.keys.vault_health()).key_file_ok is False
    reply = await anonymous.post("/v1/setup/admin", json=_first_admin_body(), headers=header)
    assert (reply.status_code, _code(reply)) == (503, "platform.unavailable")
    assert len(await world.keys.master_key_infos(world.operator())) == 1
    # A second attempt keeps that key rather than refusing over it.
    again = await anonymous.post("/v1/setup/admin", json=_first_admin_body(), headers=header)
    assert (again.status_code, _code(again)) == (503, "platform.unavailable")
    assert len(await world.keys.master_key_infos(world.operator())) == 1


async def test_the_provider_step_waits_for_a_passing_test(
    operator: httpx.AsyncClient, world: World
) -> None:
    """Step 4's rule is M4's: completed when a provider's test is ``ok``. A provider that was
    added and failed its test is not a completed step, which is the whole point of testing it."""
    await world.through_step(3)
    world.providers.statuses = ["untested", "failing"]
    early = await operator.post("/v1/setup/steps/4", json={"state": "done"})
    assert (early.status_code, _code(early)) == (409, "setup.step_incomplete")
    world.providers.statuses = ["failing", "ok"]
    done = await operator.post("/v1/setup/steps/4", json={"state": "done"})
    assert done.status_code == 200
    assert world.steps()["4"] == "done"


async def test_a_process_with_no_providers_leaves_the_step_incomplete(world: World) -> None:
    """``NoProviderTests`` is what a process without M4 wires: no provider can have passed a test
    it could not run, so the step is incomplete rather than complete on no evidence."""
    app = FastAPI()
    install_error_handler(app)
    app.include_router(
        setup_router(
            world.setup,
            world.operators,
            SetupHooksNotBuilt(),
            world.keys,
            NoProviderTests(),
            world.feed,
        ),
        prefix="/v1",
    )
    app.dependency_overrides[current_context] = lambda: world.operator()
    await world.through_step(3)
    async with await _client(app) as http:
        reply = await http.post("/v1/setup/steps/4", json={"state": "done"})
    assert (reply.status_code, _code(reply)) == (409, "setup.step_incomplete")


async def test_the_finish_needs_the_steps_before_it_and_then_closes_setup(
    operator: httpx.AsyncClient, world: World
) -> None:
    await world.through_step(4)
    early = await operator.post("/v1/setup/finish", json={})
    assert (early.status_code, _code(early)) == (409, "setup.step_incomplete")
    await operator.post("/v1/setup/steps/5", json={"state": "skipped"})
    # Steps 1-5 settled and step 6 pending: the finish still waits, for the runner check
    # (oaf-api#33), and the first check that passes is what lets it through.
    waiting = await operator.post("/v1/setup/finish", json={})
    assert (waiting.status_code, _code(waiting)) == (409, "setup.step_incomplete")
    assert world.steps()["7"] == "pending"
    assert (await operator.post("/v1/setup/runner-check", json={})).json()["ok"] is True
    world.issue_link()  # a link printed before the finish and never used
    finished = await operator.post("/v1/setup/finish", json={})
    assert finished.status_code == 200, finished.text
    body = finished.json()
    assert body["open"] is False and body["completed_at"] is not None
    assert {row["step"]: row["state"] for row in body["steps"]}[7] == "done"
    # The unused link is invalid from here on, which is what stops a stale one reaching M1.
    assert not world.link_is_live()
    after = await operator.post("/v1/setup/steps/5", json={"state": "done"})
    assert (after.status_code, _code(after)) == (409, "setup.already_completed")


class _Onboarding:
    """M15's ``start_conversation`` as step 7 calls it, recording each start; ``refuse`` makes it
    answer as M15 does without a usable provider. ``served`` is the operation bound while it ran,
    as the gateway binds it for M1."""

    def __init__(self, refuse: str | None = None) -> None:
        self.refuse = refuse
        self.started: list[tuple[str, str, str | None, str | None]] = []

    async def start_conversation(self, ctx: TenantContext, mode: Any, target_id: str | None) -> Any:
        self.started.append((ctx.actor.id, mode, target_id, CURRENT_OPERATION.get()))
        if self.refuse is not None:
            raise ApiError(self.refuse, status=409)
        return {"id": "asc_0", "mode": mode}


async def _finish(world: World, onboarding: _Onboarding) -> httpx.Response:
    """Steps 1-6 settled, a finish refused while step 6 was pending, then the finish."""
    async with await _client(world.app(world.operator(), onboarding=onboarding)) as http:
        await world.through_step(4)
        await http.post("/v1/setup/steps/5", json={"state": "skipped"})
        early = await http.post("/v1/setup/finish", json={})
        assert (early.status_code, _code(early)) == (409, "setup.step_incomplete")
        assert onboarding.started == []  # a refused finish starts nothing
        assert (await http.post("/v1/setup/runner-check", json={})).json()["ok"] is True
        return await http.post("/v1/setup/finish", json={})


async def test_setup_finish_starts_onboarding(world: World) -> None:
    """Step 7 hands to the onboarding wizard (M15, phase 3): the finish starts the operator's
    own onboarding conversation, as ``createAssistantConversation``, once and only once setup is
    closed -- a refused finish starts nothing."""
    onboarding = _Onboarding()
    finished = await _finish(world, onboarding)
    assert finished.status_code == 200, finished.text
    assert finished.json()["open"] is False
    assert onboarding.started == [
        (world.operator().actor.id, "onboarding", None, "createAssistantConversation")
    ]


async def test_setup_finish_stands_when_the_assistant_cannot_start(world: World) -> None:
    """Setup is closed before M15 is asked, so M15 refusing (no provider usable for tool calls)
    is not a failed finish: the status is answered and Home shows the assistant's status."""
    onboarding = _Onboarding(refuse="assistant.model_cannot_use_tools")
    finished = await _finish(world, onboarding)
    assert finished.status_code == 200, finished.text
    assert finished.json()["open"] is False and len(onboarding.started) == 1


# --------------------------------------------------------------------------- operator settings


async def test_the_operator_routes_refuse_a_signed_in_user_who_is_not_the_operator(
    tenant_admin: httpx.AsyncClient, world: World
) -> None:
    """Contract section 3: the installation operator only. The refused write must also write
    nothing, which a 403 alone does not establish."""
    record = world.record_maintenance()
    before = world.recorded_origins()
    calls = (
        ("GET", "/v1/operator/origins", None),
        ("PUT", "/v1/operator/origins", {"api_public_origin": API_ORIGIN, "ui_origins": []}),
        ("GET", "/v1/operator/version", None),
        ("GET", "/v1/operator/maintenance", None),
        ("GET", f"/v1/operator/maintenance/{maintenance_id(record)}", None),
        ("GET", "/v1/operator/upgrade-check", None),
    )
    for method, path, body in calls:
        reply = await tenant_admin.request(method, path, json=body)
        assert (path, reply.status_code, _code(reply)) == (path, 403, "auth.operator_required")
    assert world.recorded_origins() == before


async def test_the_recorded_origins_answer_the_deployment_until_something_is_recorded(
    operator: httpx.AsyncClient, world: World
) -> None:
    """Contract open question 6: CORS needs a UI origin before the first admin exists, so an
    install that has recorded nothing answers from its own configuration -- and says it is plain
    HTTP, which the documented local layout is."""
    first = await operator.get("/v1/operator/origins")
    assert first.status_code == 200
    assert first.json() == {
        "api_public_origin": "http://localhost:8000",
        "ui_origins": ["http://localhost:5173"],
        "warnings": ["not_https"],
    }


async def test_the_operator_records_the_origins_and_sees_the_layout_warnings(
    operator: httpx.AsyncClient, world: World
) -> None:
    """The four layouts of the contract's own test, through the route: what is written is what is
    read back, and the warnings are derived from the pair rather than stored."""
    for api, uis, expected in (
        ("https://api.example.com", ["https://ui.example.com"], []),
        ("https://api.example.com", ["https://app.example.org"], ["cross_site"]),
        ("http://api.example.com", ["http://ui.example.com"], ["not_https"]),
        (
            "http://api.example.com",
            ["https://ui.example.org"],
            ["cross_site", "not_https"],
        ),
    ):
        written = await operator.put(
            "/v1/operator/origins", json={"api_public_origin": api, "ui_origins": uis}
        )
        assert written.status_code == 200, written.text
        assert written.json() == {
            "api_public_origin": api,
            "ui_origins": uis,
            "warnings": expected,
        }
        read = await operator.get("/v1/operator/origins")
        assert read.json() == written.json()
        assert world.recorded_origins() == (api, uis)


async def test_an_address_that_is_not_an_origin_is_refused_and_changes_nothing(
    operator: httpx.AsyncClient, world: World
) -> None:
    await operator.put(
        "/v1/operator/origins", json={"api_public_origin": API_ORIGIN, "ui_origins": [UI_ORIGIN]}
    )
    for body in (
        {"api_public_origin": API_ORIGIN, "ui_origins": ["*"]},
        {"api_public_origin": "api.example.com", "ui_origins": [UI_ORIGIN]},
        {"api_public_origin": API_ORIGIN, "ui_origins": [f"{UI_ORIGIN}/"]},
    ):
        reply = await operator.put("/v1/operator/origins", json=body)
        assert (body, reply.status_code, _code(reply)) == (body, 400, "setup.origin_invalid")
    assert world.recorded_origins() == (API_ORIGIN, [UI_ORIGIN])
    # A body that is not the shape of the operation at all is the framework's 422, and the
    # unknown field is refused rather than ignored.
    assert (
        await operator.put(
            "/v1/operator/origins",
            json={"api_public_origin": API_ORIGIN, "ui_origins": [], "tenant_id": "t"},
        )
    ).status_code == 422


# -------------------------------------------------------------------------- the version notice


async def test_the_version_notice_answers_the_running_version_and_no_latest_by_default(
    world: World,
) -> None:
    """Unset feed: the running version and ``latest: null``.

    Over ``NoReleaseFeed``, which is what ``create_app`` wires when ``OAF_RELEASE_FEED_URL`` is
    unset -- not over the double. The decision that an install does not call out unless the
    operator turns it on (chosen 2026-10-29) lives in that class and in the wiring, so a test
    using a double here would only have shown that the route can serve a ``None``.
    """
    app = FastAPI()
    install_error_handler(app)
    app.include_router(
        setup_router(
            world.setup,
            world.operators,
            SetupHooksNotBuilt(),
            world.keys,
            NoProviderTests(),
            NoReleaseFeed(),
        ),
        prefix="/v1",
    )
    app.dependency_overrides[current_context] = lambda: world.operator()
    async with await _client(app) as http:
        reply = await http.get("/v1/operator/version")
    assert reply.status_code == 200
    assert reply.json() == {
        "current": "0.1.0-test",
        "latest": None,
        "changelog": None,
        "release": None,
        "pieces": [],
    }


PINNED_API = "0.1.0-test+8a39a00"
RELEASE_PIECES = json.dumps(
    {
        "release": "2026.12.7",
        "pieces": [
            {"name": "api", "version": PINNED_API, "image": "ghcr.io/x/oaf-api@sha256:" + "a" * 64},
            {
                "name": "runner",
                "version": "0.4.0+2599981",
                "image": "ghcr.io/x/oaf-runner@sha256:" + "b" * 64,
            },
        ],
    }
)


async def _version_with(
    world: World, deployment: Deployment, running: Any = None
) -> dict[str, Any]:
    app = FastAPI()
    install_error_handler(app)
    app.include_router(
        setup_router(
            PostgresSetup(world.engine, deployment),
            world.operators,
            SetupHooksNotBuilt(),
            world.keys,
            NoProviderTests(),
            NoReleaseFeed(),
            running=running,
        ),
        prefix="/v1",
    )
    app.dependency_overrides[current_context] = lambda: world.operator()
    async with await _client(app) as http:
        reply = await http.get("/v1/operator/version")
    assert reply.status_code == 200
    body: dict[str, Any] = reply.json()
    return body


async def test_version_lists_the_release_pins_and_the_apis_own_report(world: World) -> None:
    """The pins come from the release; only the api reports a running version, its own. The
    runner's pin is never shown as running."""
    body = await _version_with(
        world, replace(DEPLOYMENT, release_pieces=RELEASE_PIECES, build_commit="8a39a00" + "0" * 33)
    )
    assert body["release"] == "2026.12.7"
    assert body["pieces"] == [
        {
            "name": "api",
            "pinned_version": PINNED_API,
            "pinned_image": "ghcr.io/x/oaf-api@sha256:" + "a" * 64,
            "reported_version": "0.1.0-test",
            "reported_commit": "8a39a00" + "0" * 33,
            "reported_digest": None,
            "status": "matches",
        },
        {
            "name": "runner",
            "pinned_version": "0.4.0+2599981",
            "pinned_image": "ghcr.io/x/oaf-runner@sha256:" + "b" * 64,
            "reported_version": None,
            "reported_commit": None,
            "reported_digest": None,
            "status": "not_reported",
        },
    ]


class _Running:
    """The runner's ``running_images`` as the route asks it."""

    def __init__(self, answer: RunningImages | Exception) -> None:
        self.answer = answer
        self.asked: list[RunningImagesQuery] = []

    async def running_images(self, request: RunningImagesQuery) -> RunningImages:
        self.asked.append(request)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


async def test_version_compares_what_the_runner_sees_running_with_each_pin(world: World) -> None:
    """oaf-api#83: the runner's digest for the running service, not the pin, decides the row."""
    running = _Running(
        RunningImages(
            services=[RunningService(service="runner", digests=["sha256:" + "b" * 64])],
            images=[],
        )
    )
    body = await _version_with(
        world,
        replace(DEPLOYMENT, release_pieces=RELEASE_PIECES, build_commit="8a39a00" + "0" * 33),
        running,
    )
    runner = body["pieces"][1]
    assert (runner["status"], runner["reported_digest"]) == ("matches", "sha256:" + "b" * 64)
    assert running.asked == [RunningImagesQuery(images=["sha256:" + "b" * 64])]

    swapped = _Running(
        RunningImages(
            services=[RunningService(service="runner", digests=["sha256:" + "9" * 64])],
            images=[],
        )
    )
    body = await _version_with(
        world,
        replace(DEPLOYMENT, release_pieces=RELEASE_PIECES, build_commit="8a39a00" + "0" * 33),
        swapped,
    )
    assert body["pieces"][1]["status"] == "differs"


async def test_a_runner_that_cannot_answer_leaves_the_page_up_with_rows_not_reported(
    world: World,
) -> None:
    body = await _version_with(
        world,
        replace(DEPLOYMENT, release_pieces=RELEASE_PIECES, build_commit="8a39a00" + "0" * 33),
        _Running(ApiError("platform.unavailable", status=503)),
    )
    assert [p["status"] for p in body["pieces"]] == ["matches", "not_reported"]


async def test_version_marks_the_api_as_differing_when_its_commit_is_not_the_pinned_one(
    world: World,
) -> None:
    """An image swapped by hand: the api runs another commit than the release pins."""
    body = await _version_with(
        world, replace(DEPLOYMENT, release_pieces=RELEASE_PIECES, build_commit="7649a36" + "0" * 33)
    )
    api = body["pieces"][0]
    assert (api["reported_commit"], api["status"]) == ("7649a36" + "0" * 33, "differs")


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "",
        "not json",
        '{"release": "x"}',
        '{"pieces": [{"name": "api"}]}',
        '{"pieces": [{"name": "api", "version": null, "image": "x"}]}',
    ],
)
async def test_version_without_the_release_list_answers_no_pieces_not_an_error(
    world: World, raw: str | None
) -> None:
    body = await _version_with(
        world, replace(DEPLOYMENT, release_pieces=raw, build_commit="8a39a00")
    )
    assert (body["release"], body["pieces"]) == (None, [])


async def test_the_version_notice_reports_a_newer_release_and_a_feed_it_cannot_read(
    operator: httpx.AsyncClient, world: World
) -> None:
    world.feed.latest_release = LatestRelease(version="0.2.0", changelog="* a thing")
    reply = await operator.get("/v1/operator/version")
    assert reply.json() == {
        "current": "0.1.0-test",
        "latest": "0.2.0",
        "changelog": "* a thing",
        "release": None,
        "pieces": [],
    }
    world.feed.unreachable = True
    unreachable = await operator.get("/v1/operator/version")
    assert (unreachable.status_code, _code(unreachable)) == (
        502,
        "installation.version_source_unreachable",
    )


# ---------------------------------------------------------------------- the maintenance records


async def test_the_maintenance_records_are_listed_newest_first_with_their_ids_at_the_boundary(
    operator: httpx.AsyncClient, world: World
) -> None:
    from datetime import timedelta

    oldest = world.record_maintenance("backup", "ok", ago=timedelta(minutes=30))
    middle = world.record_maintenance("restore", "ok", ago=timedelta(minutes=20))
    newest = world.record_maintenance("backup", "failed", ago=timedelta(minutes=10))
    page = await operator.get("/v1/operator/maintenance", params={"limit": 2})
    assert page.status_code == 200, page.text
    body = page.json()
    # The boundary form written out, not computed with the production helper: an id with the wrong
    # prefix or encoding would otherwise change both sides of the comparison together (rules 7).
    assert [row["id"] for row in body["items"]] == [f"mnt_{newest.hex}", f"mnt_{middle.hex}"]
    assert maintenance_id(newest) == f"mnt_{newest.hex}"  # and the helper agrees with it
    assert body["items"][0]["kind"] == "backup" and body["items"][0]["result"] == "failed"
    assert body["items"][0]["report"] == {"lines": 1}
    assert body["next_cursor"] is not None
    rest = await operator.get(
        "/v1/operator/maintenance", params={"limit": 2, "cursor": body["next_cursor"]}
    )
    assert [row["id"] for row in rest.json()["items"]] == [maintenance_id(oldest)]
    assert rest.json()["next_cursor"] is None
    # The kind filter, and one record by its id.
    only = await operator.get("/v1/operator/maintenance", params={"kind": "restore"})
    assert [row["id"] for row in only.json()["items"]] == [maintenance_id(middle)]
    one = await operator.get(f"/v1/operator/maintenance/{maintenance_id(middle)}")
    assert one.json()["id"] == maintenance_id(middle)


async def test_a_record_that_is_not_there_and_a_cursor_that_cannot_be_placed(
    operator: httpx.AsyncClient, world: World
) -> None:
    missing = await operator.get("/v1/operator/maintenance/mnt_" + "0" * 32)
    assert (missing.status_code, _code(missing)) == (404, "maintenance.not_found")
    bad_id = await operator.get("/v1/operator/maintenance/not-an-id")
    assert (bad_id.status_code, _code(bad_id)) == (400, "request.bad_id")
    bad_kind = await operator.get("/v1/operator/maintenance", params={"kind": "nonsense"})
    assert (bad_kind.status_code, _code(bad_kind)) == (400, "request.validation")
    for cursor in ("nonsense", "0" * 32):
        bad_cursor = await operator.get("/v1/operator/maintenance", params={"cursor": cursor})
        assert (cursor, _code(bad_cursor)) == (cursor, "request.bad_cursor")


# ------------------------------------------------------------------- the last upgrade check


async def test_last_upgrade_check_operator_only_and_read_only(
    operator: httpx.AsyncClient, tenant_admin: httpx.AsyncClient, world: World
) -> None:
    """P2-9d: the operator reads the last check and nothing else; no command runs from it.

    "Read-only" is asserted three ways, because none of them alone establishes it: the path
    serves no verb but ``GET``, the reads leave the record table byte-for-byte as it was, and the
    answer is derived from the row rather than from a check this request ran -- which the planted
    row's own ``to_version`` shows, since no check of that version could have run here.
    """
    assert world.maintenance_rows() == {}
    # Nothing has run yet: the one existing code, and not an empty body that reads like a pass.
    empty = await operator.get("/v1/operator/upgrade-check")
    assert (empty.status_code, _code(empty)) == (404, "maintenance.not_found")
    # A record of another kind is not an upgrade check, however recent it is.
    backup = world.record_maintenance("backup", "ok")
    still_empty = await operator.get("/v1/operator/upgrade-check")
    assert (still_empty.status_code, _code(still_empty)) == (404, "maintenance.not_found")

    record = world.record_maintenance(
        "upgrade_check",
        "failed",
        report=json.dumps(
            {
                "to_version": "9.9.9-planted",
                "durations": {"backup_seconds": 1.5, "migrate_seconds": 3.25},
                "guard_findings": ["m99_planted.unpinned has no manifest entry"],
                "failure": {"step": "guard", "module": "m99_planted"},
            }
        ),
    )
    reply = await operator.get("/v1/operator/upgrade-check")
    assert reply.status_code == 200, reply.text
    body = reply.json()
    assert body["passed"] is False
    assert body["durations"] == {"backup_seconds": 1.5, "migrate_seconds": 3.25}
    assert [p["code"] for p in body["problems"]] == ["guard_failed", "guard_finding"]
    assert body["problems"][1]["params"] == {
        "finding": "m99_planted.unpinned has no manifest entry"
    }
    # Answered out of the planted row -- no check of that version has ever run on this install --
    # and from the report, which is the fallback for a row whose ``to_version`` column is empty.
    assert body["target_version"] == "9.9.9-planted"
    # So the body carries exactly the five fields the read declares and no report of its own: the
    # whole report stays behind ``getMaintenanceRecord``.
    assert set(body) == {"target_version", "ran_at", "passed", "problems", "durations"}

    # A signed-in user who is not the operator is refused.
    refused = await tenant_admin.get("/v1/operator/upgrade-check")
    assert (refused.status_code, _code(refused)) == (403, "auth.operator_required")

    # No verb but GET is served, so there is no shape of request that could start a check.
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        other = await operator.request(method, "/v1/operator/upgrade-check", json={})
        assert (method, other.status_code) == (method, 405)

    # And every one of those requests left the command's own history exactly as the two planted
    # rows left it: nothing opened a record, which is what a check that had run would have done.
    assert world.maintenance_rows() == {
        backup: ("backup", "ok"),
        record: ("upgrade_check", "failed"),
    }


async def test_last_upgrade_check_reads_the_newest_check_and_reports_a_pass_as_a_pass(
    operator: httpx.AsyncClient, world: World
) -> None:
    """Newest first, by the same order ``listMaintenanceRecords`` pages in, and a passing check
    answers with no problems -- the negative control for the problem list over the route."""
    world.record_maintenance(
        "upgrade_check",
        "failed",
        ago=timedelta(minutes=30),
        report=json.dumps({"role_findings": ["oaf_runner is missing"]}),
    )
    newest = world.record_maintenance(
        "upgrade_check",
        "ok",
        ago=timedelta(minutes=10),
        report=json.dumps(
            {
                "to_version": "0.3.0",
                "durations": {"migrate_seconds": 4.0},
                "failure": None,
                "guard_findings": [],
                "module_edge_findings": [],
                "scratch_dropped": True,
                "space": {"database_bytes": 10, "free_bytes": 100, "required_bytes": 12},
            }
        ),
    )
    body = (await operator.get("/v1/operator/upgrade-check")).json()
    assert (body["passed"], body["problems"]) == (True, [])
    assert body["target_version"] == "0.3.0"
    # The row it answered, named by its own time rather than by its content. The document writes
    # an instant as ``...Z``, so the two are compared as instants and not as text.
    assert datetime.fromisoformat(body["ran_at"]) == world.maintenance_started_at(newest)


async def test_a_record_that_says_ok_and_carries_a_problem_is_not_answered_as_a_pass(
    operator: httpx.AsyncClient, world: World
) -> None:
    """``passed`` is both halves, in the safe direction.

    The command refuses to record ``ok`` with a finding against it -- it even downgrades a run
    whose scratch copy would not drop -- so this row is inconsistent by construction. The one
    answer that must not come out of it is a pass: this read is what an operator checks before
    running the upgrade.
    """
    world.record_maintenance(
        "upgrade_check",
        "ok",
        report=json.dumps({"guard_findings": ["m99_planted.unpinned has no manifest entry"]}),
    )
    body = (await operator.get("/v1/operator/upgrade-check")).json()
    assert body["passed"] is False
    assert [p["code"] for p in body["problems"]] == ["guard_finding"]


async def test_a_check_still_running_is_answered_as_not_finished_with_the_time_it_started(
    operator: httpx.AsyncClient, world: World
) -> None:
    """An open row is the normal state of a check **in flight**: the command opens it before the
    backup, the restore and the migrate, and closes it in a shielded ``finally``. On a real
    install that is minutes. The row cannot tell that from a process killed outright, so neither
    does the answer -- but it must not be silent, and ``ran_at`` is what the two are told apart
    by, so it names the moment the check started rather than the moment it was read.
    """
    record = world.open_maintenance("upgrade_check")
    reply = await operator.get("/v1/operator/upgrade-check")
    assert reply.status_code == 200, reply.text
    body = reply.json()
    assert (body["passed"], [p["code"] for p in body["problems"]]) == (False, ["not_finished"])
    assert datetime.fromisoformat(body["ran_at"]) == world.maintenance_started_at(record)
    assert body["target_version"] == "0.3.0"  # the column, written when the row was opened


async def test_a_stored_report_that_quotes_a_password_is_answered_without_it(
    operator: httpx.AsyncClient, world: World
) -> None:
    """A ``summary`` quoting a connection URL -- what a ``pg_dump`` error looks like -- reaches
    the operator's read with the password masked and the rest of the sentence intact."""
    leaked = "Planted-Pw-7f3c"
    url = f"postgresql://oaf_owner:{leaked}@db:5432/oaf"
    world.record_maintenance(
        "upgrade_check",
        "failed",
        report=json.dumps({"summary": f"pg_dump: connection to {url} failed"}),
    )
    reply = await operator.get("/v1/operator/upgrade-check")
    assert reply.status_code == 200, reply.text
    assert leaked not in reply.text
    body = reply.json()
    assert [p["code"] for p in body["problems"]] == ["failed"]
    assert body["problems"][0]["params"]["summary"] == (
        "pg_dump: connection to postgresql://oaf_owner:[secret]@db:5432/oaf failed"
    )


async def test_the_served_operations_are_the_twelve_the_contract_declares(world: World) -> None:
    """Read from the document the app serves, not from the router object: the router's own
    build-time check compares the same expression it builds from, and this is the thing a client
    sees. The tenant-naming rule over these operations is
    ``tests/m12/test_openapi.py::test_no_operation_names_a_tenant_unless_allowlisted``, which runs
    over the whole checked-in document.
    """
    from oaf_api.m17_setup.routes import OPERATIONS

    # Written out here, from contract M17 section 3, rather than compared against the module's own
    # ``OPERATIONS``: that constant is what the router checks itself against, so renaming an
    # operation in both places would leave a test named for the contract still passing.
    declared = {
        "getSetupStatus",
        "createFirstAdmin",
        "recoverOperatorAccess",
        "completeSetupStep",
        "createMasterKey",
        "finishSetup",
        "getPublicOrigins",
        "setPublicOrigins",
        "getInstallationVersion",
        "listMaintenanceRecords",
        "getMaintenanceRecord",
        "getLastUpgradeCheck",
        "runRunnerCheck",
    }
    document = _app(world, world.operator()).openapi()
    served = {
        operation["operationId"]
        for path in document["paths"].values()
        for operation in path.values()
    }
    assert served == declared
    assert set(OPERATIONS) == declared  # and the module's own list is the same thirteen
    # And every one of them is under /v1, as section 3 writes them.
    assert all(p.startswith("/v1/") for p in document["paths"]), sorted(document["paths"])
    # The paths themselves, which the UI and the SDKs are generated from.
    assert sorted(document["paths"]) == [
        "/v1/operator/maintenance",
        "/v1/operator/maintenance/{record_id}",
        "/v1/operator/origins",
        "/v1/operator/upgrade-check",
        "/v1/operator/version",
        "/v1/setup",
        "/v1/setup/admin",
        "/v1/setup/finish",
        "/v1/setup/master-key",
        "/v1/setup/recovery",
        "/v1/setup/runner-check",
        "/v1/setup/steps/{step}",
    ]


# ------------------------------------------------------------------ step 6, the runner check


class _Entries:
    """M13's installation stream, as a list: what ``runRunnerCheck`` audits."""

    def __init__(self) -> None:
        self.entries: list[AuditEntry] = []

    async def record_installation_audit(self, ctx: TenantContext, entry: AuditEntry) -> None:
        self.entries.append(entry)


def _audited_app(world: World, audit: _Entries, *, runner: bool = True) -> FastAPI:
    app = FastAPI()
    install_error_handler(app)
    app.include_router(
        setup_router(
            world.setup,
            world.operators,
            SetupHooksNotBuilt(),
            world.keys,
            NoProviderTests(),
            world.feed,
            audit,
            runner=RunnerCheckOverM10(world.runner) if runner else None,
        ),
        prefix="/v1",
    )
    app.dependency_overrides[current_context] = lambda: world.operator()
    return app


async def test_the_runner_check_step_is_recorded_only_by_a_check_that_passed(
    operator: httpx.AsyncClient, world: World
) -> None:
    """Step 6's work is a check that came back ``ok`` (oaf-api#33). ``completeSetupStep`` cannot
    claim it while it is pending -- a status showing step 6 done would tell an operator their boxes
    are isolated when nothing checked -- a failing check leaves it pending and names what it found,
    and a passing check records it."""
    await world.through_step(5)
    refused = await operator.post("/v1/setup/steps/6", json={"state": "done"})
    assert (refused.status_code, _code(refused)) == (409, "setup.step_incomplete")
    assert world.steps()["6"] == "pending"

    world.runner.problems = ["docker_unreachable"]
    failing = await operator.post("/v1/setup/runner-check", json={})
    assert failing.status_code == 200, failing.text
    assert failing.json() == {
        "ok": False,
        "problems": [
            {"code": "docker_unreachable", "message_key": "runner.problem.docker_unreachable"}
        ],
    }
    assert world.steps()["6"] == "pending"

    world.runner.problems = []
    passing = await operator.post("/v1/setup/runner-check", json={})
    assert passing.json() == {"ok": True, "problems": []}
    assert world.steps()["6"] == "done"
    # ``completeSetupStep`` for a step 6 the latest check passed: the status, nothing written.
    accepted = await operator.post("/v1/setup/steps/6", json={"state": "done"})
    assert accepted.status_code == 200, accepted.text
    assert {r["step"]: r["state"] for r in accepted.json()["steps"]}[6] == "done"


async def test_a_failing_check_after_a_pass_reopens_step_six_and_the_finish_waits(
    operator: httpx.AsyncClient, world: World
) -> None:
    """Review round 1: the latest completed check decides step 6 until the finish. A pass, then a
    failure, then a check that could not be made: each moves the step, and the finish is refused
    while the latest says the runner is not isolated (or not known to be)."""
    await world.through_step(5)
    await operator.post("/v1/setup/runner-check", json={})
    assert world.steps()["6"] == "done"
    world.runner.problems = ["box_reached_host"]
    await operator.post("/v1/setup/runner-check", json={})
    assert world.steps()["6"] == "pending"
    refused = await operator.post("/v1/setup/finish", json={})
    assert (refused.status_code, _code(refused)) == (409, "setup.step_incomplete")
    world.runner.problems = []
    await operator.post("/v1/setup/runner-check", json={})
    assert world.steps()["6"] == "done"
    world.runner.unavailable = True
    gone = await operator.post("/v1/setup/runner-check", json={})
    assert (gone.status_code, _code(gone)) == (503, "platform.unavailable")
    assert world.steps()["6"] == "pending"
    refused = await operator.post("/v1/setup/finish", json={})
    assert (refused.status_code, _code(refused)) == (409, "setup.step_incomplete")


@pytest.mark.parametrize(
    ("first", "second", "step"), [("pass", "fail", "pending"), ("fail", "pass", "done")]
)
async def test_of_two_overlapping_checks_the_later_started_one_wins(
    operator: httpx.AsyncClient, world: World, first: str, second: str, step: str
) -> None:
    """Two checks in flight: the earlier-started one answers **last**. Its result is older and
    must not overwrite the later-started one's, whichever way either points."""
    await world.through_step(5)
    answers = {"pass": [], "fail": ["docker_unreachable"]}
    early, late = asyncio.Event(), asyncio.Event()
    world.runner.queued = [(answers[first], early), (answers[second], late)]

    async def check() -> httpx.Response:
        return await operator.post("/v1/setup/runner-check", json={})

    older = asyncio.create_task(check())
    while world.runner.calls < 1:  # the first check has started before the second is sent
        await asyncio.sleep(0.01)
    newer = asyncio.create_task(check())
    while world.runner.calls < 2:
        await asyncio.sleep(0.01)
    late.set()
    assert (await newer).status_code == 200
    early.set()
    assert (await older).status_code == 200
    assert world.steps()["6"] == step


async def test_the_runner_check_comes_after_steps_one_to_five_and_asks_nobody_before(
    operator: httpx.AsyncClient, world: World
) -> None:
    """Section 3's one error for this operation: ``setup.step_out_of_order`` while any of steps
    1-5 is pending, answered **before** the runner is asked -- a check is two test boxes, and an
    operator who has not reached the step should not start them. A skipped step 5 is settled."""
    await world.through_step(4)
    early = await operator.post("/v1/setup/runner-check", json={})
    assert (early.status_code, _code(early)) == (409, "setup.step_out_of_order")
    assert world.runner.calls == 0
    await operator.post("/v1/setup/steps/5", json={"state": "skipped"})
    reply = await operator.post("/v1/setup/runner-check", json={})
    assert reply.status_code == 200, reply.text
    assert world.runner.calls == 1
    assert world.steps()["6"] == "done"


async def test_the_runner_check_is_refused_to_anyone_but_the_operator(
    tenant_admin: httpx.AsyncClient, world: World
) -> None:
    await world.through_step(5)
    reply = await tenant_admin.post("/v1/setup/runner-check", json={})
    assert (reply.status_code, _code(reply)) == (403, "auth.operator_required")
    assert (world.runner.calls, world.steps()["6"]) == (0, "pending")


async def test_after_setup_the_operator_may_still_run_the_check_and_no_step_moves(
    world: World,
) -> None:
    """Phase 2 plan ruling G22: an install set up in phase 1 never saw step 6, so the check stays
    callable after the finish (the operator console's Runner page) and is audited. It records no
    step -- nothing is recorded after the finish -- and on such an install step 6 stays pending."""
    await world.through_step(5)
    # A phase 1 finish: step 6 was not required then, so the row is planted as that release left it.
    world.su.execute(
        "UPDATE m17_setup.setup_state SET completed_at = now(), steps = jsonb_set(steps, "
        "ARRAY['7'], jsonb_build_object('state', 'done', 'at', now())) WHERE id = 1"
    )
    world.su.commit()
    audit = _Entries()
    world.runner.problems = ["broker_unreachable", "box_image_missing"]
    async with await _client(_audited_app(world, audit)) as http:
        reply = await http.post("/v1/setup/runner-check", json={})
        world.runner.problems = []
        passing = await http.post("/v1/setup/runner-check", json={})
    assert reply.status_code == 200, reply.text
    assert [p["code"] for p in reply.json()["problems"]] == [
        "broker_unreachable",
        "box_image_missing",
    ]
    assert passing.json()["ok"] is True
    assert (world.steps()["6"], world.steps()["7"]) == ("pending", "done")
    assert [(e.scope, e.action, e.target_kind, e.after) for e in audit.entries] == [
        (
            "installation",
            "setup.runner_checked",
            "installation",
            {
                "checked": True,
                "ok": False,
                "problems": ["broker_unreachable", "box_image_missing"],
                "step": None,
            },
        ),
        (
            "installation",
            "setup.runner_checked",
            "installation",
            {"checked": True, "ok": True, "problems": [], "step": None},
        ),
    ]


async def test_a_process_that_cannot_reach_the_runner_answers_unavailable_and_records_nothing(
    world: World,
) -> None:
    """No service token wires no runner client (``NoRunnerCheck``): a check that was not made is
    neither a pass nor a problem with the runner, so it is 503 and step 6 stays pending."""
    await world.through_step(5)
    async with await _client(_audited_app(world, _Entries(), runner=False)) as http:
        reply = await http.post("/v1/setup/runner-check", json={})
    assert (reply.status_code, _code(reply)) == (503, "platform.unavailable")
    assert world.steps()["6"] == "pending"


async def test_a_step_recorded_after_the_finish_is_refused_by_the_route_and_the_definer(
    operator: httpx.AsyncClient, world: World
) -> None:
    """``setup.already_completed`` before anything else: the route used to ask M3 or M4 whether a
    step's work was done on an install that was already finished, and answer
    ``setup.step_incomplete`` for it."""
    await world.through_step(4)
    await operator.post("/v1/setup/steps/5", json={"state": "skipped"})
    await operator.post("/v1/setup/runner-check", json={})
    assert (await operator.post("/v1/setup/finish", json={})).status_code == 200
    for step in (3, 4, 5, 6):
        refused = await operator.post(f"/v1/setup/steps/{step}", json={"state": "done"})
        assert (step, refused.status_code, _code(refused)) == (step, 409, "setup.already_completed")
    again = await operator.post("/v1/setup/finish", json={})
    assert (again.status_code, _code(again)) == (409, "setup.already_completed")


def test_the_handoff_code_is_served_in_clear() -> None:
    """A ``SecretStr`` serialises to ``**********``, so the response model carries a serialiser.

    Without it the body is well formed and useless, and the only way to notice is for somebody to
    try to sign in with it -- the same fault M2's one-time buyer key has its own test for. The
    route that returns this answers 503 until A131 lands, so this is the model on its own.
    """
    served = FirstAdminCreated(handoff_code=SecretStr("planted-handoff-code")).model_dump_json()
    assert '"handoff_code":"planted-handoff-code"' in served
    assert "*" not in served
