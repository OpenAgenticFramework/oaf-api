# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Support grants and delegations (oaf-api#138) on the real module, beyond the kernel suite.

The kernel's ``M02TenancySuite`` drives most of the contract (``tests/contract/test_m02_real.py``).
What is here is what it does not reach, each written so that putting the fault back turns it red:

* the request email reaches the buyer's owners and admins and nobody else, and a request
  succeeds with email off;
* the cross-tenant negatives: buyer A's admin can neither see nor act on buyer B's grant, a
  publisher cannot approve its own grant in any credential it holds, and a delegation reaches no
  grant operation -- refused **at the route, before any read**, and again in the service;
* ``oaf.current_delegation_actions()`` answers for the presented credential and no other;
* the installation delegation lives 15 minutes, and the returned, recorded and stored expiries are
  one value (ruling S3);
* the buyer sees its publisher by name and never by id (S4);
* the half of ``test_suspension_stops_every_token_kind`` the suite cannot run here (its last line
  needs exports, which have no definer).
"""

from collections.abc import AsyncIterator
from datetime import timedelta
from typing import Any

import httpx2 as httpx
import psycopg
import pytest
from fastapi import FastAPI
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m02_tenancy import error_code
from pydantic import SecretStr

from oaf_api.m02_tenancy.routes import tenancy_router
from tests.m02.harness import RealM02Harness, value_hash

DAY = timedelta(hours=24)


async def _publisher(h: RealM02Harness, name: str = "Pub") -> TenantContext:
    return await h.member(await h.seed_tenant(name, is_publisher=True), "owner")


async def _buyer(h: RealM02Harness, pub: TenantContext, name: str = "Acme") -> str:
    return await h.seed_tenant(name, kind="buyer", parent=pub.tenant_id)


async def _approved(h: RealM02Harness, pub: TenantContext, buyer: str) -> tuple[TenantContext, str]:
    admin = await h.member(buyer, "admin")
    grant = await h.tenancy.request(pub, buyer, ["definitions.read"], timedelta(hours=2), "t")
    await h.tenancy.decide(admin, grant.id, True)
    return admin, grant.id


async def _install_delegation(
    h: RealM02Harness, pub: TenantContext, buyer: str, actions: list[str]
) -> tuple[Any, TenantContext]:
    inst = await h.seed_installation(buyer, pub.tenant_id)
    issued = await h.tenancy.issue_delegation_token(pub, installation_id=inst, actions=actions)
    return issued, await h.resolve(issued.token)


# --- the request email ------------------------------------------------------------------------


async def test_a_request_mails_each_owner_and_admin_of_that_buyer_and_nobody_else(
    harness: RealM02Harness,
) -> None:
    pub = await _publisher(harness)
    buyer, sibling = await _buyer(harness, pub, "B1"), await _buyer(harness, pub, "B2")
    stranger = await _buyer(harness, await _publisher(harness, "Rival"), "B3")
    owner, admin = await harness.member(buyer, "owner"), await harness.member(buyer, "admin")
    for role in ("builder", "viewer", "operator"):
        await harness.member(buyer, role)  # type: ignore[arg-type]
    sibling_admin = await harness.member(sibling, "admin")
    await harness.member(stranger, "admin")
    await harness.member(stranger, "owner")
    emails = {c.tenant_id + c.actor.id: await harness.email_of(c.actor.id) for c in (owner, admin)}

    await harness.tenancy.request(pub, buyer, ["definitions.read"], DAY, "ticket 1")
    sent = await harness.sent_emails("support_grant_requested")
    assert sorted(sent) == sorted(emails.values())
    # The publisher's own owner is not mailed either: the request is the buyer's to answer.
    assert await harness.email_of(pub.actor.id) not in sent

    # A second buyer's request reaches its admin and not the first buyer's: the recipients follow
    # the event's tenant, not whoever asked last.
    await harness.tenancy.request(pub, sibling, ["definitions.read"], DAY, "ticket 2")
    added = (await harness.sent_emails("support_grant_requested"))[len(sent) :]
    assert added == [await harness.email_of(sibling_admin.actor.id)]


async def test_a_request_succeeds_with_email_off_and_queues_nothing(
    harness: RealM02Harness,
) -> None:
    pub = await _publisher(harness)
    buyer = await _buyer(harness, pub)
    await harness.member(buyer, "admin")
    harness.notices.configure_email(False)
    grant = await harness.tenancy.request(pub, buyer, ["definitions.read"], DAY, "ticket")
    assert grant.state == "requested"
    assert await harness.run_request_mail() == 1  # the consumer ran, and was told not_configured
    assert harness.notices.outbox == []


async def test_the_request_consumer_runs_only_as_a_job(harness: RealM02Harness) -> None:
    pub = await _publisher(harness)
    buyer = await _buyer(harness, pub)
    admin = await harness.member(buyer, "admin")
    assert await error_code(harness.mail.deliver(admin)) == "auth.credential_kind_not_accepted"
    job = await harness.context(buyer, "job")
    assert [r.status for r in await harness.mail.deliver(job)] == ["queued"]


# --- cross-tenant negatives -------------------------------------------------------------------


async def test_one_buyers_admin_can_neither_see_nor_act_on_another_buyers_grant(
    harness: RealM02Harness,
) -> None:
    pub = await _publisher(harness)
    a, b = await _buyer(harness, pub, "A"), await _buyer(harness, pub, "B")
    admin_a, admin_b = await harness.member(a, "admin"), await harness.member(b, "admin")
    own = await harness.tenancy.request(pub, a, ["definitions.read"], DAY, "a")
    theirs = await harness.tenancy.request(pub, b, ["definitions.read"], DAY, "b")
    listed = await harness.tenancy.list_for_buyer(admin_a, PageParams())
    assert [g.id for g in listed.items] == [own.id]
    for step in (
        harness.tenancy.decide(admin_a, theirs.id, True),
        harness.tenancy.decide(admin_a, theirs.id, False),
        harness.tenancy.revoke(admin_a, theirs.id),
    ):
        assert await error_code(step) == "tenant.grant_not_found"
    # Nothing moved, and B's own admin can still approve it.
    assert [
        g.state for g in (await harness.tenancy.list_for_buyer(admin_b, PageParams())).items
    ] == ["requested"]
    assert (await harness.tenancy.decide(admin_b, theirs.id, True)).state == "approved"


async def test_a_publisher_cannot_approve_its_own_grant_with_any_credential_it_holds(
    harness: RealM02Harness,
) -> None:
    pub = await _publisher(harness)
    buyer = await _buyer(harness, pub)
    await harness.member(buyer, "admin")
    grant = await harness.tenancy.request(pub, buyer, ["definitions.read"], DAY, "t")
    # Its own session: the grant is not one it may decide, so it answers as if there were none.
    assert await error_code(harness.tenancy.decide(pub, grant.id, True)) == (
        "tenant.grant_not_found"
    )
    # Its own API key: approve is a person's decision, a session only.
    key = await harness.resolve(await harness.api_key_for(pub, "owner"))
    assert await error_code(harness.tenancy.decide(key, grant.id, True)) == (
        "auth.credential_kind_not_accepted"
    )
    # A delegation into the buyer, which carries the buyer as its tenant.
    _, dctx = await _install_delegation(harness, pub, buyer, ["installation.manage"])
    assert dctx.tenant_id == buyer
    assert await error_code(harness.tenancy.decide(dctx, grant.id, True)) == (
        "auth.credential_kind_not_accepted"
    )
    assert harness.su.execute(
        "SELECT state FROM oaf.support_grant_links WHERE grant_id = %s", (to_uuid(grant.id, "sgr"),)
    ).fetchone() == ("requested",)


async def test_a_delegation_reaches_no_grant_operation_in_the_service(
    harness: RealM02Harness,
) -> None:
    pub = await _publisher(harness)
    buyer = await _buyer(harness, pub)
    _, grant = await _approved(harness, pub, buyer)
    issued, dctx = await _install_delegation(harness, pub, buyer, ["installation.manage"])
    inst = harness.su.execute(
        "SELECT installation_id FROM m02_tenancy.delegations WHERE id = %s",
        (to_uuid(issued.delegation_id, "dlg"),),
    ).fetchone()
    assert inst is not None
    steps = {
        "request": harness.tenancy.request(dctx, buyer, ["definitions.read"], DAY, "r"),
        "decide": harness.tenancy.decide(dctx, grant, True),
        "revoke": harness.tenancy.revoke(dctx, grant),
        "list_for_buyer": harness.tenancy.list_for_buyer(dctx, PageParams()),
        "list_for_publisher": harness.tenancy.list_for_publisher(dctx, PageParams()),
        "issue_delegation_token": harness.tenancy.issue_delegation_token(
            dctx, support_grant_id=grant, actions=["definitions.read"]
        ),
        "issue_install_delegation": harness.tenancy.issue_install_delegation(dctx, buyer),
        "end_installation_access": harness.tenancy.end_installation_access(
            dctx, from_uuid(inst[0], "inst")
        ),
    }
    for name, step in steps.items():
        assert await error_code(step) == "auth.credential_kind_not_accepted", name
    # The delegation is still live, and the grant still approved: nothing was revoked by the try.
    assert (await harness.resolve(issued.token)).tenant_id == buyer
    assert harness.su.execute(
        "SELECT state FROM oaf.support_grant_links WHERE grant_id = %s", (to_uuid(grant, "sgr"),)
    ).fetchone() == ("approved",)


class _Spy:
    """The service behind the router, recording every attribute a route reaches for."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.reached: list[str] = []

    def __getattr__(self, name: str) -> Any:
        self.reached.append(name)
        return getattr(self.inner, name)


class _NoOperator:
    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None:
        raise AssertionError("no operator route is driven here")


@pytest.fixture
async def routes(harness: RealM02Harness) -> AsyncIterator[tuple[httpx.AsyncClient, _Spy, list]]:
    """M2's router over the real service behind a spy, with M1's real authorizer, and a caller
    the test sets in ``caller[0]``."""
    spy = _Spy(harness.service)
    caller: list[TenantContext] = []
    app = FastAPI()
    install_error_handler(app)
    app.include_router(
        tenancy_router(spy, harness.m01.authorizer, _NoOperator()),  # type: ignore[arg-type]
        prefix="/v1",
    )
    app.dependency_overrides[current_context] = lambda: caller[0]
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as http:
        yield http, spy, caller


GRANT_ROUTES = (
    (
        "POST",
        "/v1/buyer-tenants/{buyer}/support-grants",
        {"actions": ["definitions.read"], "duration_hours": 1, "reason": "r"},
    ),
    ("GET", "/v1/requested-support-grants", None),
    ("GET", "/v1/support-grants", None),
    ("POST", "/v1/support-grants/{grant}/approval", None),
    ("POST", "/v1/support-grants/{grant}/rejection", None),
    ("POST", "/v1/support-grants/{grant}/revocation", None),
    (
        "POST",
        "/v1/delegation-tokens",
        {"support_grant_id": "{grant}", "actions": ["definitions.read"]},
    ),
)


async def test_a_delegation_is_refused_by_every_grant_route_before_any_read(
    harness: RealM02Harness, routes: tuple[httpx.AsyncClient, _Spy, list]
) -> None:
    http, spy, caller = routes
    pub = await _publisher(harness)
    buyer = await _buyer(harness, pub)
    _, grant = await _approved(harness, pub, buyer)
    _, dctx = await _install_delegation(harness, pub, buyer, ["installation.manage"])
    caller.append(dctx)
    for method, path, body in GRANT_ROUTES:
        url = path.format(buyer=buyer, grant=grant)
        payload = (
            None
            if body is None
            else {k: (v.format(grant=grant) if isinstance(v, str) else v) for k, v in body.items()}
        )
        spy.reached.clear()
        reply = await http.request(method, url, json=payload)
        assert (reply.status_code, reply.json()["error"]["code"]) == (
            403,
            "auth.credential_kind_not_accepted",
        ), url
        assert spy.reached == [], (url, spy.reached)
    # The control: the publisher's own session reaches the service through the same routes.
    caller[0] = pub
    spy.reached.clear()
    reply = await http.get("/v1/requested-support-grants")
    assert reply.status_code == 200, reply.text
    assert spy.reached == ["list_for_publisher"]
    assert [g["id"] for g in reply.json()["items"]] == [grant]


async def test_approval_routes_admit_a_session_only(
    harness: RealM02Harness, routes: tuple[httpx.AsyncClient, _Spy, list]
) -> None:
    http, spy, caller = routes
    pub = await _publisher(harness)
    buyer = await _buyer(harness, pub)
    admin = await harness.member(buyer, "admin")
    grant = await harness.tenancy.request(pub, buyer, ["definitions.read"], DAY, "t")
    caller.append(await harness.resolve(await harness.api_key_for(admin, "admin")))
    for verb in ("approval", "rejection"):
        reply = await http.post(f"/v1/support-grants/{grant.id}/{verb}")
        assert reply.json()["error"]["code"] == "auth.credential_kind_not_accepted", verb
    assert spy.reached == []
    caller[0] = admin
    reply = await http.post(f"/v1/support-grants/{grant.id}/approval")
    assert (reply.status_code, reply.json()["state"]) == (200, "approved"), reply.text


async def test_the_delegation_token_route_shows_the_token_once_in_clear(
    harness: RealM02Harness, routes: tuple[httpx.AsyncClient, _Spy, list]
) -> None:
    http, _, caller = routes
    pub = await _publisher(harness)
    buyer = await _buyer(harness, pub)
    _, grant = await _approved(harness, pub, buyer)
    caller.append(pub)
    reply = await http.post(
        "/v1/delegation-tokens", json={"support_grant_id": grant, "actions": ["definitions.read"]}
    )
    assert reply.status_code == 200, reply.text
    body = reply.json()
    assert "*" not in body["token"], "the token was masked on its way out"
    ctx = await harness.resolve(SecretStr(body["token"]))
    assert (ctx.tenant_id, ctx.credential, body["buyer_id"]) == (buyer, "delegation", buyer)
    both = await http.post(
        "/v1/delegation-tokens",
        json={"support_grant_id": grant, "installation_id": "inst_x", "actions": ["x"]},
    )
    assert both.status_code == 422


# --- the delegation's own actions (ruling S1) -------------------------------------------------


async def test_current_delegation_actions_answers_for_the_presented_credential_only(
    harness: RealM02Harness,
) -> None:
    pub = await _publisher(harness)
    buyer = await _buyer(harness, pub)
    inst = await harness.seed_installation(buyer, pub.tenant_id)
    read = await harness.tenancy.issue_delegation_token(
        pub, installation_id=inst, actions=["installation.data.read"]
    )
    manage = await harness.tenancy.issue_delegation_token(
        pub, installation_id=inst, actions=["installation.manage"]
    )
    tenancy = harness.tenancy
    assert await tenancy.delegation_actions(await harness.resolve(read.token)) == {
        "installation.data.read"
    }
    assert await tenancy.delegation_actions(await harness.resolve(manage.token)) == {
        "installation.manage"
    }
    # Every other kind is refused by the service, and the definer answers it nothing.
    assert await error_code(tenancy.delegation_actions(pub)) == "auth.credential_kind_not_accepted"
    url = harness.install.url("oaf_app", harness.database)
    with psycopg.connect(url) as conn:
        conn.execute(
            "SELECT set_config('app.credential_hash', %s, true), "
            "set_config('app.tenant_id', %s, true)",
            (pub.credential_hash.get_secret_value(), str(to_uuid(pub.tenant_id, "ten"))),
        )
        assert conn.execute("SELECT oaf.current_delegation_actions()").fetchone() == ([],)
    # A revoked delegation carries nothing, at once.
    admin = await harness.member(buyer, "admin")
    await harness.tenancy.end_installation_access(admin, inst)
    assert await error_code(harness.resolve(read.token)) == "auth.unauthenticated"
    with psycopg.connect(url) as conn:
        conn.execute(
            "SELECT set_config('app.credential_hash', %s, true), "
            "set_config('app.tenant_id', %s, true)",
            (value_hash(read.token).get_secret_value(), str(to_uuid(buyer, "ten"))),
        )
        assert conn.execute("SELECT oaf.current_delegation_actions()").fetchone() == ([],)


async def test_an_installation_delegation_lives_15_minutes_and_says_so_everywhere(
    harness: RealM02Harness,
) -> None:
    pub = await _publisher(harness)
    buyer = await _buyer(harness, pub)
    issued, _ = await _install_delegation(harness, pub, buyer, ["installation.manage"])
    stored = harness.su.execute(
        "SELECT c.expires_at - c.created_at, c.expires_at FROM oaf.credentials c WHERE c.hash = %s",
        (value_hash(issued.token).get_secret_value(),),
    ).fetchone()
    recorded = harness.su.execute(
        "SELECT expires_at FROM m02_tenancy.delegations WHERE id = %s",
        (to_uuid(issued.delegation_id, "dlg"),),
    ).fetchone()
    assert stored is not None and recorded is not None
    assert stored[0] == timedelta(minutes=15)
    assert issued.expires_at == stored[1] == recorded[0]


# --- what each side sees ----------------------------------------------------------------------


async def test_the_buyer_sees_its_publisher_by_name_and_never_by_id(
    harness: RealM02Harness,
) -> None:
    await _publisher(harness, "Bystander")  # another publisher's name must not be the answer
    pub = await _publisher(harness, "Northwind")
    buyer = await _buyer(harness, pub)
    admin = await harness.member(buyer, "admin")
    grant = await harness.tenancy.request(pub, buyer, ["definitions.read"], DAY, "t")
    seen = (await harness.tenancy.list_for_buyer(admin, PageParams())).items
    assert [(g.id, g.publisher_name, g.buyer_id) for g in seen] == [(grant.id, "Northwind", None)]
    decided = await harness.tenancy.decide(admin, grant.id, True)
    assert (decided.publisher_name, decided.buyer_id) == ("Northwind", None)
    shown = repr(seen) + seen[0].model_dump_json() + decided.model_dump_json()
    assert pub.tenant_id not in shown and pub.tenant_id.removeprefix("ten_") not in shown
    # The publisher's own view names the buyer, and its own name.
    mine = (await harness.tenancy.list_for_publisher(pub, PageParams())).items
    assert [(g.id, g.publisher_name, g.buyer_id) for g in mine] == [(grant.id, "Northwind", buyer)]
    # A workspace with no parent is told nothing.
    url = harness.install.url("oaf_app", harness.database)
    with psycopg.connect(url) as conn:
        conn.execute(
            "SELECT set_config('app.credential_hash', %s, true), "
            "set_config('app.tenant_id', %s, true)",
            (pub.credential_hash.get_secret_value(), str(to_uuid(pub.tenant_id, "ten"))),
        )
        assert conn.execute("SELECT m02_tenancy.parent_workspace_name()").fetchone() == (None,)


# --- ending installation access ---------------------------------------------------------------


async def test_end_installation_access_is_the_parties_only(harness: RealM02Harness) -> None:
    pub = await _publisher(harness)
    buyer = await _buyer(harness, pub)
    issued, _ = await _install_delegation(harness, pub, buyer, ["installation.manage"])
    inst = harness.su.execute(
        "SELECT installation_id FROM m02_tenancy.delegations WHERE id = %s",
        (to_uuid(issued.delegation_id, "dlg"),),
    ).fetchone()
    assert inst is not None
    inst_id = from_uuid(inst[0], "inst")
    other = await harness.member(await _buyer(harness, pub, "Other"), "admin")
    assert await error_code(harness.tenancy.end_installation_access(other, inst_id)) == (
        "tenant.installation_not_allowed"
    )
    assert (await harness.resolve(issued.token)).tenant_id == buyer  # untouched by the stranger
    assert await error_code(harness.tenancy.end_installation_access(other, "inst_nope")) == (
        "tenant.installation_not_allowed"
    )
    await harness.tenancy.end_installation_access(pub, inst_id)  # the publisher is a party too
    assert await error_code(harness.resolve(issued.token)) == "auth.unauthenticated"


# --- suspension (the half of the suite's test this repository can run) -----------------------


async def test_suspending_a_buyer_stops_its_api_key_run_and_delegation(
    harness: RealM02Harness,
) -> None:
    pub = await _publisher(harness)
    buyer = await _buyer(harness, pub)
    owner = await harness.member(buyer, "owner")
    issued, _ = await _install_delegation(harness, pub, buyer, ["installation.manage"])
    api_key, run = await harness.bearer("api_key", buyer), await harness.bearer("run", buyer)
    for value in (api_key, run, issued.token):
        assert (await harness.resolve(value)).tenant_id == buyer
    await harness.tenancy.suspend_buyer(pub, buyer, "unpaid")
    for value in (api_key, run, issued.token):
        assert await error_code(harness.resolve(value)) == "tenant.suspended"
    assert (await harness.tenancy.get_tenant_state(owner)).state == "suspended"
    with pytest.raises(ApiError) as caught:
        await harness.tenancy.issue_delegation_token(
            pub, installation_id="inst_" + "0" * 32, actions=["installation.manage"]
        )
    assert caught.value.code == "tenant.no_access"  # the publisher itself is not suspended


# --- the identity refusal (glue PR #213) -----------------------------------------------------


async def test_a_grant_that_is_not_the_callers_is_no_access_and_only_its_own_is_not_active(
    harness: RealM02Harness,
) -> None:
    """One answer, ``tenant.no_access``, for a grant id that names nothing, is malformed, is
    another publisher's or names the caller's own tenant as buyer; ``tenant.grant_not_active``
    only for the caller's own grant that is not live -- and the same grant works once approved."""
    pub = await _publisher(harness)
    buyer = await _buyer(harness, pub)
    admin = await harness.member(buyer, "admin")
    rival = await _publisher(harness, "Rival")
    _, theirs = await _approved(harness, rival, await _buyer(harness, rival, "Theirs"))
    mine = await harness.tenancy.request(pub, buyer, ["definitions.read"], DAY, "t")

    def issue(ctx: TenantContext, grant: str) -> Any:
        return harness.tenancy.issue_delegation_token(
            ctx, support_grant_id=grant, actions=["definitions.read"]
        )

    for grant in ("sgr_" + "0" * 32, "not-a-grant", theirs, buyer):
        assert await error_code(issue(pub, grant)) == "tenant.no_access", grant
    assert await error_code(issue(pub, mine.id)) == "tenant.grant_not_active"
    # The buyer's own admin naming the grant asked of it is not its publisher: no_access too.
    buyer_key = await harness.resolve(await harness.api_key_for(admin, "admin"))
    assert await error_code(issue(buyer_key, mine.id)) == "tenant.no_access"
    await harness.tenancy.decide(admin, mine.id, True)
    assert (await harness.resolve((await issue(pub, mine.id)).token)).tenant_id == buyer


async def test_an_installation_that_is_not_the_callers_is_no_access_and_its_own_cannot_exist(
    harness: RealM02Harness,
) -> None:
    """The installation half of the same refusal, and why its fourth case is driven by nobody.

    ``M02TenancySuite.test_identity_refusal_issue_delegation_token`` sweeps ``installation_id``
    over three cases and demands one ``(code, status)`` for all of them; those three are here too.
    The fourth -- an installation whose buyer is the caller itself -- is **not representable**:
    ``oaf.installations`` carries ``CHECK (tenant_id <> publisher_tenant_id)``, as
    ``m02_tenancy.delegations`` and ``m02_tenancy.support_grants`` do, so a row seeded with
    ``seed_installation(pub, pub)`` cannot be written at all. oaf-kernel ``ca15a79`` dropped that
    case from the suite for exactly that reason and recorded it beside
    ``IDENTITY_REFUSALS_NOT_SWEPT``, so **this is the only test that reads the invariant**: it is
    asserted below rather than assumed, because an invariant nobody measures is indistinguishable
    from one that was quietly dropped. ``delegation_buyer``'s ``AND i.tenant_id <> caller`` is the
    same rule a second time, one layer up, and stays.
    """
    pub = await _publisher(harness)
    rival = await _publisher(harness, "Rival")
    rival_inst = await harness.seed_installation(
        await _buyer(harness, rival, "Theirs"), rival.tenant_id
    )

    def issue(installation: str) -> Any:
        return harness.tenancy.issue_delegation_token(
            pub, installation_id=installation, actions=["installation.manage"]
        )

    seen: dict[str, tuple[str | None, int | None]] = {}
    for installation in ("inst_" + "0" * 32, "not-an-installation", rival_inst):
        try:
            await issue(installation)
        except ApiError as exc:
            seen[installation] = (exc.code, exc.status)
        else:
            seen[installation] = (None, None)
    assert set(seen.values()) == {("tenant.no_access", 403)}, seen

    # The suite's fourth case, and the one reason it is not driven against this implementation.
    with pytest.raises(psycopg.errors.CheckViolation):
        await harness.seed_installation(pub.tenant_id, pub.tenant_id)
