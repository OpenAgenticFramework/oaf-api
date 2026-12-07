# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``installExtensionPackage``'s refusal of a tenant session (oaf-api#466 round 2).

The contract answers ``auth.forbidden`` to anyone but the installation operator, in either scope.
The operator gate (``require_operator``) answers ``auth.operator_required``, so the route asks who
the caller is first; the control is that the operator still goes through the gate.
"""

import httpx2 as httpx
from fastapi import FastAPI
from oaf_kernel.context import Actor, TenantContext, current_context
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.ids import new_id
from pydantic import SecretStr

from oaf_api.m05_tools.routes_packages import packages_router

BODY = {
    "archive_file_id": "fil_a",
    "signature_file_ids": ["fil_b"],
    "certificate_file_ids": ["fil_c"],
    "scope": "installation",
}


class _Packages:
    def __init__(self, operator: bool) -> None:
        self.operator = operator
        self.installs = 0

    async def require_operator(self, ctx: TenantContext) -> None:
        if not self.operator:
            raise ApiError("auth.forbidden", status=403)

    async def install(self, ctx: TenantContext, body: object) -> object:
        self.installs += 1
        raise ApiError("package.signature_invalid", status=400)


class _Gate:
    def __init__(self) -> None:
        self.asked = 0

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None:
        self.asked += 1
        raise ApiError("auth.operator_required", status=403)


def _ctx() -> TenantContext:
    return TenantContext(
        tenant_id=new_id("ten"),
        actor=Actor(kind="user", id=new_id("usr")),
        credential="session",
        credential_hash=SecretStr("not-a-real-hash"),
        source="ui",
        request_id="req-m05",
    )


async def _post(packages: _Packages, gate: _Gate) -> httpx.Response:
    app = FastAPI()
    install_error_handler(app)
    app.include_router(packages_router(packages, gate), prefix="/v1")  # type: ignore[arg-type]
    app.dependency_overrides[current_context] = _ctx
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
        return await client.post("/v1/extension-packages", json=BODY)


async def test_a_tenant_session_installing_in_installation_scope_is_forbidden() -> None:
    packages, gate = _Packages(operator=False), _Gate()
    reply = await _post(packages, gate)
    assert reply.status_code == 403
    assert reply.json()["error"]["code"] == "auth.forbidden"
    assert (gate.asked, packages.installs) == (0, 0)


async def test_the_operator_still_goes_through_the_gate() -> None:
    packages, gate = _Packages(operator=True), _Gate()
    reply = await _post(packages, gate)
    assert reply.json()["error"]["code"] == "auth.operator_required"
    assert (gate.asked, packages.installs) == (1, 0)
