# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""How this module reaches a provider: through M10's egress proxy, never a socket of its own (R18).

Two seams, and they exist for different reasons.

``KeyTestFetch`` is **this module's own port**, one method, carrying the provider the request is
being made for as well as the request. Production ignores that target — :class:`ProxiedKeyTest` is
three lines over ``EgressFetch`` — and it is there because a key test's *outcome* belongs to a
provider, not to a URL: two providers of one tenant can have the same kind, the same address and
the same key and must still be able to answer differently (contract M04 section 6's
``set_key_test_outcome``). A test double keyed on the URL cannot tell them apart, so the port
carries the one fact that can.

``RunnerEgress`` is the production ``EgressFetch``: the internal client for ``oaf-runner``'s
``/internal/m10/v1/proxy_fetch`` (ADR 0020), with the caller's credential bound so the adapter
forwards the pair and the callee resolves the tenant from it.

**Why a key test is two requests and not one.** ``proxy_fetch`` answers one
``egress.unreachable`` for a refused address and an unreachable target alike, deliberately, so the
call is no oracle for internal reachability — which also means **this process cannot know whether
an address may be reached until it has asked.** A tenant's key must never be handed to an address
the proxy has not vetted, and R18 puts the address rules in M10, where the resolver and the
operator's allowlist are. So a key test for a provider that *has* a key first makes the same
request with **no credential at all** (:meth:`KeyTests.vet`): its status is discarded and only a
refusal is read. A keyless provider sends one request, because it has nothing to protect.

That is what makes "a refused address reads no key and stores nothing" true of the real service and
not only of the fake. The cost is one unauthenticated request per key test, and the way to remove
it is an M10 operation that vets an address without fetching — raised on oaf-api#17 rather than
worked around here.

**Asking an Ollama what each model can do** (:meth:`KeyTests.ollama_capabilities`) is one more
keyless request per model whose listing entry did not say. Each goes through the proxy like the
listing did, and is bounded three ways: at most :data:`OLLAMA_SHOW_MAX` models,
:data:`OLLAMA_SHOW_CONCURRENCY` at a time, :data:`OLLAMA_SHOW_TIMEOUT_S` each and
:data:`OLLAMA_SHOW_BUDGET_S` for all of them. A model whose answer did not come back in time, or
came back as anything but a readable answer, keeps what it had unknown and the model table answers
for it.
"""

import asyncio
import logging
from collections.abc import Sequence
from dataclasses import dataclass, replace
from typing import Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m10_runner import (
    EGRESS_UNREACHABLE,
    EgressFetch,
    OutboundRequest,
    OutboundResponse,
    RunnerInternalV1,
)
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError
from oaf_kernel.providers.types import ProviderKind
from pydantic import SecretStr

from oaf_api.m04_providers.catalogue import (
    OLLAMA_SHOW_MAX,
    Listed,
    auth_header,
    listing_request,
    ollama_show_request,
    parse_ollama_show,
    parse_ollama_show_reasoning,
)

__all__ = [
    "KeyTestFetch",
    "KeyTestTarget",
    "KeyTests",
    "ProxiedKeyTest",
    "RunnerEgress",
    "key_test_request",
]

# Every refusal and every failure of a fetch answers this one code, with no details (R18), and
# this module answers one ``provider.unreachable`` for it (Ruling 4, ruled 2026-11-03).
PROVIDER_UNREACHABLE = "provider.unreachable"
#: ``/api/show`` requests to one Ollama in flight at once.
OLLAMA_SHOW_CONCURRENCY = 4
#: Seconds for one ``/api/show``; the proxy's own limit is longer and is the backstop.
OLLAMA_SHOW_TIMEOUT_S = 5.0
#: Seconds for all of one listing's ``/api/show`` requests together, so a key test stays bounded.
OLLAMA_SHOW_BUDGET_S = 15.0

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class KeyTestTarget:
    """Which provider a key test is for. ``provider_id`` is ``None`` before the row exists."""

    kind: ProviderKind
    name: str
    provider_id: str | None = None


class KeyTestFetch(Protocol):
    """One platform-side request for one provider, through the egress proxy."""

    async def fetch(
        self, ctx: TenantContext, target: KeyTestTarget, request: OutboundRequest
    ) -> OutboundResponse: ...


class ProxiedKeyTest:
    """The production port: ``EgressFetch.proxy_fetch``, with the target dropped."""

    def __init__(self, egress: EgressFetch) -> None:
        self._egress = egress

    async def fetch(
        self, ctx: TenantContext, target: KeyTestTarget, request: OutboundRequest
    ) -> OutboundResponse:
        return await self._egress.proxy_fetch(ctx, request)


class RunnerEgress:
    """``EgressFetch`` over ``oaf-runner``'s internal listener (ADR 0020 point 3, caller ``api``).

    The credential is bound around the call so the kernel's client forwards
    ``OAF-On-Behalf-Of`` and ``OAF-Source``; neither the request nor the response is logged, and
    the operation is declared ``returns_secret`` so the adapter never masks the injected header on
    its way out.
    """

    def __init__(self, client: RunnerInternalV1) -> None:
        self._client = client

    async def proxy_fetch(self, ctx: TenantContext, request: OutboundRequest) -> OutboundResponse:
        with bind_credential(ctx):
            return await self._client.proxy_fetch(request)


def key_test_request(
    kind: ProviderKind,
    base_url: str | None,
    region: str | None,
    key: SecretStr | None,
) -> OutboundRequest:
    """The model-listing request for ``kind``, with the key — if any — only in ``injected_headers``.

    ``injected_headers`` is the field the proxy drops entirely on a cross-origin hop and never
    restores (M10 rule 2); a credential in ``headers`` is refused at validation. So a key reaches
    the wire through this one call site and no other.
    """
    method, url, headers = listing_request(kind, base_url, region)
    injected: dict[str, SecretStr] = {}
    auth = auth_header(kind)
    if key is not None and auth is not None:
        header, scheme = auth
        value = key.get_secret_value()
        injected[header] = SecretStr(f"{scheme} {value}" if scheme else value)
    return OutboundRequest(
        method=method, url=url, route_kind="key_test", headers=headers, injected_headers=injected
    )


class KeyTests:
    """The two calls a key test makes, each mapping ``egress.unreachable`` to the M4 code."""

    def __init__(self, fetch: KeyTestFetch) -> None:
        self._fetch = fetch

    async def vet(
        self,
        ctx: TenantContext,
        target: KeyTestTarget,
        base_url: str | None,
        region: str | None = None,
    ) -> None:
        """Ask the proxy whether this address may be reached, carrying no credential.

        The answer's *status* is discarded on purpose: a 401, a 404 and a 503 all say the address
        was reachable, which is the only question being asked. Anything the proxy refuses — a
        private, loopback, link-local, metadata or platform address, a name that does not resolve,
        a target that is down — is one ``provider.unreachable``.
        """
        await self.send(ctx, target, key_test_request(target.kind, base_url, region, None))

    async def send(
        self, ctx: TenantContext, target: KeyTestTarget, request: OutboundRequest
    ) -> OutboundResponse:
        try:
            return await self._fetch.fetch(ctx, target, request)
        except ApiError as refused:
            if refused.code == EGRESS_UNREACHABLE:
                # No details: the refusal must say no more than a failure does, or the call
                # becomes an oracle for what the installation can reach (R18).
                raise ApiError(PROVIDER_UNREACHABLE, status=502) from None
            raise

    async def ollama_capabilities(
        self,
        ctx: TenantContext,
        target: KeyTestTarget,
        base_url: str | None,
        models: Sequence[Listed],
    ) -> list[Listed]:
        """``models`` with ``tools`` and ``reasoning_modes`` filled from ``/api/show`` where the
        listing left either unknown. A recent ``/api/tags`` says tools but never thinking levels,
        so a thinking model is asked even then.

        Never raises for a model it could not ask about: that model keeps what it had.
        """
        unknown = [m.name for m in models if m.tools is None or m.reasoning_modes is None][
            :OLLAMA_SHOW_MAX
        ]
        if not unknown:
            return list(models)
        gate = asyncio.Semaphore(OLLAMA_SHOW_CONCURRENCY)

        async def one(name: str) -> tuple[bool | None, tuple[str, ...] | None]:
            async with gate:
                method, url, headers, body = ollama_show_request(base_url, name)
                try:
                    request = OutboundRequest(
                        method=method,
                        url=url,
                        route_kind="key_test",
                        headers=headers,
                        body=body,
                    )
                    async with asyncio.timeout(OLLAMA_SHOW_TIMEOUT_S):
                        response = await self.send(ctx, target, request)
                except Exception as exc:  # one model's answer never fails the listing
                    logger.info("ollama /api/show not read: %s", type(exc).__name__)
                    return None, None
                if not 200 <= response.status < 300:
                    return None, None
                body = response.body
                return parse_ollama_show(body), parse_ollama_show_reasoning(body)

        tasks = {name: asyncio.create_task(one(name)) for name in unknown}
        done, pending = await asyncio.wait(tasks.values(), timeout=OLLAMA_SHOW_BUDGET_S)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        found = {name: task.result() for name, task in tasks.items() if task in done}
        out: list[Listed] = []
        for model in models:
            tools, modes = found.get(model.name, (None, None))
            out.append(
                replace(
                    model,
                    tools=model.tools if model.tools is not None else tools,
                    reasoning_modes=(
                        model.reasoning_modes if model.reasoning_modes is not None else modes
                    ),
                )
            )
        return out
