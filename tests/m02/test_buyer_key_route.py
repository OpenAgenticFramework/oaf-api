# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The buyer's first API key must leave the route in clear, exactly once.

Ruling R16: a publisher receives a buyer key only from ``createBuyerTenant``, once, and never
again -- ``test_publisher_cannot_mint_buyer_key_after_creation`` is the proof there is no second
chance. So a response that carries anything other than the value is not a cosmetic fault: the
buyer's only credential is gone the moment it is serialised, and nothing in the service, the
database or the logs can recover it.

``BuyerApiKey.value`` is a ``SecretStr``, and a ``SecretStr`` serialises to ``**********``. Every
other test in this change reads the value off the service's return object, where it is intact, so
none of them can see this. This one goes through the route.

It does not use ``create_app``: that process builds M2 without a vault (oaf-api#118), so
``createBuyerTenant`` answers 503 there and the body could never be reached. The router is mounted
over the harness's vault-wired service instead, which is the smallest arrangement that serialises a
real response.
"""

import logging
from collections.abc import AsyncIterator
from typing import Any

import httpx2 as httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.errors import install_error_handler
from pydantic import SecretStr

from oaf_api.m02_tenancy.routes import tenancy_router
from tests.m02.harness import RealM02Harness


def absent(secret: str, haystack: str, where: str) -> None:
    """Assert ``secret`` is not in ``haystack`` **without either operand reaching the output.**

    A plain ``assert secret not in haystack`` is rewritten by pytest into an explanation that
    prints both sides, so the one run where it fails -- the run that found a leak -- writes the
    live credential into the test output and from there into a CI log. That is the exposure this
    file exists to prevent, arriving through the check for it.

    The message names the surface and nothing else. ``where`` is a fixed string from the caller,
    never derived from the value.
    """
    if secret in haystack:
        raise AssertionError(f"the one-time key appeared in {where}")


def present(haystack: object, where: str) -> None:
    """Assert there is something to search, so an absence check cannot pass over nothing."""
    if not haystack:
        raise AssertionError(f"{where} is empty, so searching it establishes nothing")


def test_the_absence_helper_refuses_without_naming_the_secret() -> None:
    """The helper above is load-bearing for a security assertion, so it gets its own.

    Both halves: it must fail when the secret is there, and its failure must not contain the
    secret. A helper that quietly never fails would make every check in this file green, and one
    that printed the value would reintroduce the exposure it exists to avoid.
    """
    secret = "oafk_ten_0192f0aa4c3b7d6e8f9a0b1c2d3e4f50_" + "a" * 64
    absent(secret, "nothing to see here", "a clean haystack")  # does not raise
    with pytest.raises(AssertionError) as failed:
        absent(secret, f"leaked: {secret}", "a dirty haystack")
    assert secret not in str(failed.value)
    assert "a dirty haystack" in str(failed.value)
    with pytest.raises(AssertionError):
        present([], "an empty haystack")


class _AllowAll:
    """The role check, out of the way: this test is about serialisation, not authorisation."""

    async def authorize(self, ctx: TenantContext, action: str) -> None:
        return None


class _NoOperator:
    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None:
        raise AssertionError("no operator route is driven here")


@pytest.fixture
async def client(harness: RealM02Harness) -> AsyncIterator[tuple[httpx.AsyncClient, Any]]:
    """M2's router over the harness's real service, with one caller's context bound."""
    publisher = await harness.member(await harness.seed_tenant("Pub", is_publisher=True), "owner")
    app = FastAPI()
    install_error_handler(app)
    app.include_router(tenancy_router(harness.service, _AllowAll(), _NoOperator()), prefix="/v1")
    app.dependency_overrides[current_context] = lambda: publisher
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as http:
        yield http, publisher


async def test_the_route_returns_the_buyer_key_and_not_a_mask(
    client: tuple[httpx.AsyncClient, Any], harness: RealM02Harness
) -> None:
    http, publisher = client
    reply = await http.post("/v1/buyer-tenants", json={"name": "Acme", "default_language": "en"})
    assert reply.status_code == 200, reply.text
    body = reply.json()
    value = body["api_key"]["value"]
    assert value != "**********", "the one-time key was masked on its way out"
    # Never the value in an assertion message: a failure here would put a live credential into the
    # pytest output and from there into a CI log, which is the thing this file is about.
    assert "*" not in value, "the returned key looks masked or partly masked"
    # And it is the real credential, not merely an unmasked-looking string: it resolves, and it
    # resolves in the buyer rather than in the publisher that asked for it.
    ctx = await harness.resolve(SecretStr(value))
    assert ctx.tenant_id == body["tenant"]["id"] != publisher.tenant_id


async def test_the_clear_key_reaches_the_caller_and_nowhere_else(
    client: tuple[httpx.AsyncClient, Any], harness: RealM02Harness, caplog: pytest.LogCaptureFixture
) -> None:
    """The other half of R16: shown once, and recorded nowhere.

    The suite's own ``test_create_buyer_returns_its_api_key_once`` asserts both halves, and is
    deselected here for a clock defect in a different assertion (oaf-kernel#68) -- so the half
    about the key not leaking went with it, through no fault of its own. This is that half, over
    the surfaces this change actually writes to.

    Written **after** the route now returns the value in clear, which is when it starts to matter:
    while the response was a mask there was no clear value anywhere for anything to leak.
    """
    http, _ = client
    with caplog.at_level(logging.DEBUG):
        reply = await http.post(
            "/v1/buyer-tenants", json={"name": "Acme", "default_language": "en"}
        )
    assert reply.status_code == 200, reply.text
    value = reply.json()["api_key"]["value"]
    # Long enough that finding it in a haystack means something -- and never printed, for the same
    # reason the assertion above does not print it.
    assert len(value) > 40, "the returned key is too short to be a bearer value"

    # The events M2 wrote, read from storage rather than from a sink: rule 10 puts an event in the
    # transaction of its change, so the stored row is the one that could carry it.
    events = await harness.events()
    present(events, "M2's outbox")
    absent(value, repr([event.model_dump() for event in events]), "an outbox event")

    # Both audit streams, read as the superuser so the wall hides nothing from this reader.
    entries = await harness.audit()
    absent(
        value,
        repr([(entry.action, entry.target_id, entry.text) for entry in entries]),
        "an audit entry",
    )

    # The credential tables hold the hash, never the value.
    rows = harness.su.execute(
        "SELECT hash, kind FROM oaf.credentials WHERE kind = 'api_key'"
    ).fetchall()
    present(rows, "the api_key credential rows")
    absent(value, repr(rows), "a stored credential row")

    # The logs of the request that produced it, captured around the POST rather than after it.
    # This is the surface none of the assertions above can see: a request logger, an echo of a
    # response body, a traceback carrying the model.
    absent(value, caplog.text, "the logs of the create request")

    # The error path that really did hold this value is in tests/m02/test_app_wiring.py, where
    # the app resolves bearers for itself: this app's context dependency is overridden to one
    # caller, so presenting another credential here changes nothing and an assertion over it
    # would pass without exercising anything. That is where the refusal's body and logs are
    # checked for the value.
