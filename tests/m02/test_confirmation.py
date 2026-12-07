# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``deleteCurrentTenant``'s confirmation name, through the route (phase 1 Review Focus 5).

The owner types the workspace's name to confirm. A62 compares it after trimming surrounding
whitespace and exactly otherwise -- case included -- so a name pasted with a stray space still
deletes, and a name that is merely similar does not.

Through the route rather than the service, because the body is where the typed name arrives and
where a validation rule added later (a length floor, a pattern) would quietly change what "the
same name" means. The router is mounted over the harness's vault-wired service, as
``test_buyer_key_route.py`` does and for the same reason: ``create_app`` builds M2 without a vault
(oaf-api#118), so a deletion there answers 503 before the name is ever compared.
"""

from collections.abc import AsyncIterator
from typing import Any

import httpx2 as httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.errors import install_error_handler
from oaf_kernel.ids import to_uuid

from oaf_api.m02_tenancy.routes import tenancy_router
from tests.m02.harness import RealM02Harness


class _AllowAll:
    """The role check, out of the way: this file is about the name, not about who may delete."""

    async def authorize(self, ctx: TenantContext, action: str) -> None:
        return None


class _NoOperator:
    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None:
        raise AssertionError("no operator route is driven here")


@pytest.fixture
async def acme(harness: RealM02Harness) -> AsyncIterator[tuple[httpx.AsyncClient, str]]:
    """An owner's session in a workspace named ``Acme``, bound to M2's router."""
    tenant = await harness.seed_tenant("Acme")
    owner = await harness.member(tenant, "owner")
    app = FastAPI()
    install_error_handler(app)
    app.include_router(tenancy_router(harness.service, _AllowAll(), _NoOperator()), prefix="/v1")
    app.dependency_overrides[current_context] = lambda: owner
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as http:
        yield http, tenant


def _code(reply: Any) -> str | None:
    body = reply.json()
    return body.get("error", {}).get("code") if isinstance(body, dict) else None


async def test_delete_confirmation_trims_surrounding_whitespace(
    acme: tuple[httpx.AsyncClient, str], harness: RealM02Harness
) -> None:
    http, tenant = acme
    reply = await http.post("/v1/tenant/deletion", json={"confirm_name": "  Acme  "})
    assert reply.status_code == 200, reply.text
    body = reply.json()
    assert (body["id"], body["state"], body["name"]) == (tenant, "deleted", "Acme")
    assert body["purge_after"] is not None
    # And it really is deleted, read from the row rather than from the response.
    row = harness.su.execute(
        "SELECT state FROM m02_tenancy.tenants WHERE id = %s",
        (to_uuid(tenant, "ten"),),
    ).fetchone()
    assert row == ("deleted",)


@pytest.mark.parametrize("typed", ["\tAcme\n", "Acme"])
async def test_delete_confirmation_accepts_the_name_with_any_surrounding_whitespace(
    acme: tuple[httpx.AsyncClient, str], typed: str
) -> None:
    """Tabs and newlines are whitespace too, and an exact name needs no trimming at all."""
    http, _ = acme
    reply = await http.post("/v1/tenant/deletion", json={"confirm_name": typed})
    assert reply.status_code == 200, reply.text


async def test_delete_confirmation_other_name_refused(
    acme: tuple[httpx.AsyncClient, str], harness: RealM02Harness
) -> None:
    http, tenant = acme
    reply = await http.post("/v1/tenant/deletion", json={"confirm_name": "acme"})
    assert (reply.status_code, _code(reply)) == (400, "tenant.confirmation_mismatch"), reply.text
    row = harness.su.execute(
        "SELECT state FROM m02_tenancy.tenants WHERE id = %s",
        (to_uuid(tenant, "ten"),),
    ).fetchone()
    assert row == ("active",), "a refused confirmation deleted the workspace"


@pytest.mark.parametrize("typed", ["Ac me", "Acme.", "", "   "])
async def test_inner_differences_and_an_empty_name_are_mismatches(
    acme: tuple[httpx.AsyncClient, str], typed: str
) -> None:
    """Only the ends are trimmed: an inner space or an extra character is a different name, and
    an empty or blank one is a name that does not match rather than a validation error."""
    http, _ = acme
    reply = await http.post("/v1/tenant/deletion", json={"confirm_name": typed})
    assert (reply.status_code, _code(reply)) == (400, "tenant.confirmation_mismatch"), reply.text
