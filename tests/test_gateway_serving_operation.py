# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M12's gateway binds the operation a request is serving (M01's phase 3 amendment; oaf-api#52).

M1 admits the meta assistant's run, and an undo context, only while ``CURRENT_OPERATION`` names
an operation they may serve; unset, it refuses them. So a gateway that never binds it admits
neither to any route. This drives a mounted route through the real gateway and reads the value
the handler sees.
"""

from datetime import timedelta

import httpx
from fastapi import APIRouter, FastAPI
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION
from oaf_kernel.contracts.m17_setup import PublicOrigins
from oaf_kernel.fakes.clock import FakeClock
from oaf_kernel.fakes.m01_identity import FakeIdentity
from oaf_kernel.ids import new_id

from oaf_api.m12_outside_doors.gateway import ApiGateway
from oaf_api.m12_outside_doors.rate_limit import AddressRateLimiter
from oaf_api.m12_outside_doors.versions import first_release


class _Origins:
    async def get_public_origins(self) -> PublicOrigins:
        return PublicOrigins(api_public_origin="", ui_origins=[], warnings=[])


class _NoLimit:
    async def check(self, ctx: TenantContext) -> None:
        return None


async def test_a_mounted_route_runs_with_its_operation_bound_and_unbound_after() -> None:
    clock = FakeClock()
    identity = FakeIdentity(clock=clock.now)
    gateway = ApiGateway(
        identity=identity,
        setup=_Origins(),
        rate_limiter=_NoLimit(),
        address_limiter=AddressRateLimiter(clock.now),
        clock=clock.now,
        release="9.9.9-test",
        versions=first_release(),
    )
    app = FastAPI()
    gateway.install(app)
    router = APIRouter()

    @router.get("/probe", operation_id="probeOperation")
    async def probe() -> dict[str, str | None]:
        return {"serving": CURRENT_OPERATION.get()}

    gateway.mount("probe", router)
    value, _ = identity.issue("session", new_id("ten"), new_id("usr"), timedelta(hours=1))
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://gateway.test"
    ) as client:
        answer = await client.get(
            "/v1/probe", headers={"Authorization": f"Bearer {value.get_secret_value()}"}
        )
    assert answer.status_code == 200, answer.text
    assert answer.json() == {"serving": "probeOperation"}
    assert CURRENT_OPERATION.get() is None
