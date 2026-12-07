# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``TokenStreamGuard`` (M12 section 2a point 7; ADR 0009 point 6).

While a stream is open, the presenting credential is re-checked through
``M01.is_credential_live`` every 5 seconds, on a fixed grid from the moment the stream opened; the
stream closes, with nothing more sent, at the first re-check that finds it revoked or expired. A
chunk that arrives once a re-check is due waits for that re-check, so nothing is sent past a due
check that would have closed the stream.

``TenantContext`` carries no expiry and M01 offers no call that returns one, so expiry is seen by
the same re-check: the stream closes within 5 seconds of the token's ``expires_at`` (exactly at it
when the expiry falls on the grid). Closing exactly at ``expires_at`` needs the expiry in the
context or from M01; recorded on oaf-api#7.

``wake()`` makes every open stream look at the clock now instead of at its next timer; a test that
moves an injected clock calls it, as ``FakeGateway.advance`` does for the fake.
"""

import asyncio
import contextlib
from collections.abc import AsyncIterator, Callable
from datetime import datetime, timedelta
from typing import Any, Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m12_gateway import STREAM_RECHECK_SECONDS
from oaf_kernel.errors import ApiError

RECHECK = timedelta(seconds=STREAM_RECHECK_SECONDS)


class CredentialLiveness(Protocol):
    async def is_credential_live(self, ctx: TenantContext) -> bool: ...


class TokenStreamGuard:
    """``StreamGuard`` over M01's liveness check and a clock."""

    def __init__(self, credentials: CredentialLiveness, clock: Callable[[], datetime]) -> None:
        self._credentials = credentials
        self._clock = clock
        self._wakers: set[asyncio.Event] = set()

    def wake(self) -> None:
        for event in self._wakers:
            event.set()

    async def guard(self, ctx: TenantContext, stream: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
        if not await self._credentials.is_credential_live(ctx):
            raise ApiError("auth.unauthenticated", status=401)
        return self._guarded(ctx, stream)

    async def _guarded(
        self, ctx: TenantContext, stream: AsyncIterator[bytes]
    ) -> AsyncIterator[bytes]:
        next_check = self._clock() + RECHECK
        wake = asyncio.Event()
        self._wakers.add(wake)
        pending: asyncio.Future[bytes] | None = None

        async def must_close() -> bool:
            nonlocal next_check
            now = self._clock()
            if now < next_check:
                return False
            while next_check <= now:  # catch up the grid; one look at the row covers it
                next_check += RECHECK
            return not await self._credentials.is_credential_live(ctx)

        try:
            while not await must_close():
                if pending is None:
                    pending = asyncio.ensure_future(anext(stream))
                waiter = asyncio.ensure_future(wake.wait())
                racing: set[asyncio.Future[Any]] = {pending, waiter}
                timeout = max(0.0, (next_check - self._clock()).total_seconds())
                try:
                    await asyncio.wait(racing, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)
                finally:
                    waiter.cancel()
                wake.clear()
                if pending.done():
                    done, pending = pending, None
                    try:
                        chunk = done.result()
                    except StopAsyncIteration:
                        return
                    if await must_close():
                        return
                    yield chunk
        finally:
            self._wakers.discard(wake)
            if pending is not None:
                pending.cancel()
                with contextlib.suppress(BaseException):
                    await pending
            aclose = getattr(stream, "aclose", None)
            if aclose is not None:
                await aclose()
