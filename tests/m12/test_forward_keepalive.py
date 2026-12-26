# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The gateway drops an idle connection before its upstream does (oaf-api#124)."""

import httpx
import uvicorn

from tests.m12.test_forward import Setup


async def test_the_gateway_drops_an_idle_connection_well_before_its_upstream() -> None:
    """Every upstream is served by uvicorn at its default keep-alive. A connection the gateway
    still holds when that runs out can be closing as a call goes out on it."""
    gateway = Setup().gateway
    gateway._http = None  # the client the process builds for itself, not this harness's stub
    client = gateway._client()
    try:
        transport = client._transport
        assert isinstance(transport, httpx.AsyncHTTPTransport)
        expiry = transport._pool._keepalive_expiry
        server = uvicorn.Config("unused:app").timeout_keep_alive
        assert expiry is not None
        assert expiry <= server / 2, f"the gateway keeps {expiry} s, the upstream {server} s"
    finally:
        await client.aclose()
