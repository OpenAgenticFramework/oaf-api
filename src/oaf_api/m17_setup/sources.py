# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The two things M17 reads outside its own schema: a workspace's provider tests, and the feed.

**The provider test (step 4).** Contract M17 section 3 completes step 4 "when a provider's test is
``ok``", and names no operation to ask with: M4's internal interface has no list, so the read here
goes through the same operation the setup screen itself calls, ``listProviders``, narrowed to the
one question step 4 asks. **That edge is undeclared in the contract** and is raised on the issue;
this is the narrowest shape it can take -- one method, one boolean, no provider data kept.

**The release feed (the version notice).** Off unless the operator turns it on, which is the
decision taken on 2026-10-29: an install that calls out to check for new versions does so because
somebody chose it. Configured and unreachable is ``installation.version_source_unreachable``;
unset is ``latest: null`` and no request at all.
"""

import asyncio
import json
from typing import Protocol

import httpx
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m04_providers import Provider
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import MAX_LIMIT, Page, PageParams

from oaf_api.m17_setup.routes import LatestRelease

__all__ = [
    "FEED_DEADLINE_S",
    "FEED_TIMEOUT_S",
    "HttpReleaseFeed",
    "ProviderPages",
    "ProviderTestsOverPages",
]

# A provider list page, and how many pages step 4's question will read. A first run has one
# provider; the bound is here so a workspace with thousands cannot make one status request walk
# them all, and it is stated rather than implied: past it the answer is "no passing test", which
# leaves step 4 incomplete and is the refusing direction.
MAX_PAGES = 5

FEED_TIMEOUT_S = 5.0
# The whole call, not one socket operation: a reply that keeps arriving slowly resets the client's
# timeout indefinitely, and this is a request path.
FEED_DEADLINE_S = 10.0
# The feed's answer is read up to this and no further: the URL is the operator's to set, and a
# reply with no end would otherwise hold a status request open.
MAX_FEED_BYTES = 256 * 1024


class ProviderPages(Protocol):
    """``listProviders`` as M4 serves it, which is all step 4 reads.

    Typed with the kernel's own ``Provider`` rather than a one-field stand-in: the field step 4
    reads is ``status``, and reading it off the declared type means a rename in the contract is a
    type error here instead of a silently false answer.
    """

    async def list_providers(self, ctx: TenantContext, params: PageParams) -> Page[Provider]: ...


class ProviderTestsOverPages:
    """Whether any provider of this workspace last tested ``ok`` (``status == "ok"``)."""

    def __init__(self, providers: ProviderPages) -> None:
        self._providers = providers

    async def any_provider_tested_ok(self, ctx: TenantContext) -> bool:
        cursor: str | None = None
        for _ in range(MAX_PAGES):
            page = await self._providers.list_providers(
                ctx, PageParams(limit=MAX_LIMIT, cursor=cursor)
            )
            if any(item.status == "ok" for item in page.items):
                return True
            cursor = page.next_cursor
            if cursor is None:
                return False
        return False


class HttpReleaseFeed:
    """The newest release the configured feed names, with its notes.

    Reads the two fields a release carries -- its tag and its body -- so the feed can be the glue
    repository's GitHub releases without this module knowing anything else about the shape. Any
    failure at all is one error: unreachable, a reply that is not JSON, a reply with no tag, or a
    reply larger than the cap are each "could not check for a new version right now", because none
    of them tells the operator anything they could act on differently.
    """

    def __init__(self, url: str, client: httpx.AsyncClient) -> None:
        self._url = url
        self._client = client

    async def latest(self) -> LatestRelease | None:
        try:
            async with asyncio.timeout(FEED_DEADLINE_S):
                found = json.loads(await self._read())
            tag = found["tag_name"]
            if not isinstance(tag, str) or not tag:
                raise ValueError("the feed named no version")
            notes = found.get("body")
        except (httpx.HTTPError, TimeoutError, ValueError, KeyError, TypeError) as exc:
            raise ApiError("installation.version_source_unreachable", status=502) from exc
        return LatestRelease(version=tag, changelog=notes if isinstance(notes, str) else None)

    async def _read(self) -> bytes:
        """The reply, **streamed**, and never more than the cap of it.

        ``client.get`` would read the whole body into memory before anything here could look at
        the length: slicing what it returned would bound the parsing and not the reading, so a
        reply of any size would already have been downloaded. Streaming stops at the first chunk
        that takes the total past the cap, and the whole call sits inside one deadline, because
        the client's timeout is per operation -- a server that sends a byte often enough resets it
        for ever.
        """
        read = bytearray()
        async with self._client.stream(
            "GET",
            self._url,
            timeout=FEED_TIMEOUT_S,
            follow_redirects=False,
            headers={"accept": "application/json"},
        ) as reply:
            reply.raise_for_status()
            async for chunk in reply.aiter_bytes():
                # Checked **before** the chunk is kept, so what this install holds never passes
                # the cap: a decoded chunk can be much larger than the one that arrived, and
                # appending first would allocate it before refusing it.
                if len(read) + len(chunk) > MAX_FEED_BYTES:
                    raise ValueError("the feed's reply is larger than this install will read")
                read += chunk
        return bytes(read)
