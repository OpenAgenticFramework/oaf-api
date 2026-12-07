# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The two reads M17 makes outside its own schema (``m17_setup/sources.py``, oaf-api#18).

Neither needs a database: the provider read is a page of providers, and the feed is an HTTP reply
through a transport, which is the only way to drive what a reply nobody controls does to it.
"""

import asyncio
import json

import httpx
import pytest
from oaf_kernel.errors import ApiError

from oaf_api.m17_setup import sources
from oaf_api.m17_setup.sources import (
    MAX_FEED_BYTES,
    MAX_PAGES,
    HttpReleaseFeed,
    ProviderTestsOverPages,
)
from tests.m17.harness import ProviderPagesDouble

FEED = "https://example.com/releases/latest"


def _ctx():  # type: ignore[no-untyped-def]
    from oaf_kernel.context import Actor, TenantContext
    from pydantic import SecretStr

    return TenantContext(
        tenant_id="ten_" + "0" * 32,
        actor=Actor(kind="user", id="usr_" + "0" * 32),
        credential="session",
        credential_hash=SecretStr("planted"),
        source="ui",
        request_id="req-1",
    )


# --------------------------------------------------------------------------- the provider read


async def test_a_passing_provider_test_is_what_step_four_reads() -> None:
    ctx = _ctx()
    assert await ProviderTestsOverPages(ProviderPagesDouble("ok")).any_provider_tested_ok(ctx)
    assert not await ProviderTestsOverPages(
        ProviderPagesDouble("untested", "failing")
    ).any_provider_tested_ok(ctx)
    # No provider at all: the step is not complete, and this is the case a fresh install is in.
    assert not await ProviderTestsOverPages(ProviderPagesDouble()).any_provider_tested_ok(ctx)


async def test_the_read_follows_the_pages_and_stops_at_its_bound() -> None:
    """A workspace with more providers than one page: the answer is still found. And past the
    bound the answer is "no passing test", which leaves step 4 incomplete -- the refusing
    direction, stated rather than left to whatever the page size happens to be.
    """
    ctx = _ctx()
    pages = ProviderPagesDouble(*(["failing"] * 3 + ["ok"]), per_page=2)
    assert await ProviderTestsOverPages(pages).any_provider_tested_ok(ctx)
    assert pages.pages_read == 2
    beyond = ProviderPagesDouble(*(["failing"] * (MAX_PAGES * 2) + ["ok"]), per_page=2)
    assert not await ProviderTestsOverPages(beyond).any_provider_tested_ok(ctx)
    assert beyond.pages_read == MAX_PAGES


# ------------------------------------------------------------------------------- the release feed


def _client(handler) -> httpx.AsyncClient:  # type: ignore[no-untyped-def]
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_the_feed_answers_the_newest_release_and_its_notes() -> None:
    async with _client(
        lambda request: httpx.Response(200, json={"tag_name": "v0.2.0", "body": "* a thing"})
    ) as client:
        latest = await HttpReleaseFeed(FEED, client).latest()
    assert latest is not None
    assert (latest.version, latest.changelog) == ("v0.2.0", "* a thing")


async def test_a_release_with_no_notes_is_a_release() -> None:
    async with _client(lambda request: httpx.Response(200, json={"tag_name": "v0.2.0"})) as client:
        latest = await HttpReleaseFeed(FEED, client).latest()
    assert latest is not None and latest.changelog is None


@pytest.mark.parametrize(
    "handler",
    [
        pytest.param(lambda r: httpx.Response(500, text="boom"), id="the feed is broken"),
        pytest.param(lambda r: httpx.Response(404, text="gone"), id="the address is wrong"),
        pytest.param(lambda r: httpx.Response(200, text="not json"), id="not json"),
        pytest.param(lambda r: httpx.Response(200, json={}), id="no version named"),
        pytest.param(lambda r: httpx.Response(200, json={"tag_name": ""}), id="an empty version"),
        pytest.param(
            lambda r: httpx.Response(200, json={"tag_name": 2}), id="a version that is a number"
        ),
        pytest.param(
            lambda r: httpx.Response(200, json=[{"tag_name": "v1"}]), id="a list, not a release"
        ),
        pytest.param(
            lambda r: httpx.Response(302, headers={"location": "https://elsewhere.example"}),
            id="a redirect, which is not followed",
        ),
    ],
)
async def test_a_feed_that_cannot_be_read_is_one_error(handler) -> None:  # type: ignore[no-untyped-def]
    """Every failure is ``installation.version_source_unreachable``: unreachable, not JSON, no
    version, or a redirect. None of them tells the operator anything they could act on
    differently, and none of them may reach a caller as a 500."""
    async with _client(handler) as client:
        with pytest.raises(ApiError) as refused:
            await HttpReleaseFeed(FEED, client).latest()
    assert refused.value.code == "installation.version_source_unreachable"
    assert refused.value.status == 502


class _CountingStream(httpx.AsyncByteStream):
    """A reply that keeps arriving, and a count of how much of it was actually read."""

    def __init__(self, chunk: bytes, chunks: int, *, pause_s: float = 0.0) -> None:
        self.chunk = chunk
        self.chunks = chunks
        self.pause_s = pause_s
        self.read = 0

    async def __aiter__(self):  # type: ignore[no-untyped-def]
        for _ in range(self.chunks):
            if self.pause_s:
                await asyncio.sleep(self.pause_s)
            self.read += len(self.chunk)
            yield self.chunk


async def test_a_reply_larger_than_the_cap_stops_being_read_at_the_cap() -> None:
    """The address is the operator's to set, so the size of the reply is not something this
    install trusts -- and the cap has to bound the **reading**, not the parsing.

    ``client.get`` reads the whole body into memory before anything here can look at its length,
    so slicing what it returned refused a reply that had already been downloaded in full. This
    measures what was read: the stream is asked for 40 chunks of 64 KiB (2.5 MiB) and stops a
    little past the 256 KiB cap.
    """
    chunk = b"x" * (64 * 1024)
    stream = _CountingStream(chunk, 40)
    async with _client(lambda request: httpx.Response(200, stream=stream)) as client:
        with pytest.raises(ApiError) as refused:
            await HttpReleaseFeed(FEED, client).latest()
    assert refused.value.code == "installation.version_source_unreachable"
    # What the counter can see is what the transport **yielded**, and a reader cannot refuse half
    # a chunk: it stops on the first one that would take the total past the cap, so the stream
    # yielded at most the cap plus that chunk. (Nothing past the cap is *kept* -- the check is
    # before the append -- which is a property of the buffer and not visible from out here.)
    assert stream.read <= MAX_FEED_BYTES + len(chunk), stream.read
    assert stream.read >= MAX_FEED_BYTES, stream.read  # and it did read up to the cap
    assert stream.read < 40 * len(chunk), "the whole reply was read before being refused"


async def test_a_reply_just_inside_the_cap_is_read() -> None:
    """The control for the test above: the cap is what refused that reply, not the streaming."""
    fits = json.dumps({"tag_name": "v1", "body": "x" * 1000}).encode()
    assert len(fits) < MAX_FEED_BYTES
    async with _client(
        lambda request: httpx.Response(200, stream=_CountingStream(fits, 1))
    ) as client:
        latest = await HttpReleaseFeed(FEED, client).latest()
    assert latest is not None and latest.version == "v1"


async def test_a_feed_that_keeps_trickling_is_cut_off_by_the_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The client's timeout is **per operation**: a server that sends a byte often enough resets
    it for ever, and this is a request path. So the whole call sits inside one deadline.

    Driven for real -- a stream that pauses between chunks and never ends -- with the deadline
    moved down so the test does not wait ten seconds for it.
    """
    monkeypatch.setattr(sources, "FEED_DEADLINE_S", 0.3)
    stream = _CountingStream(b"{", 10_000, pause_s=0.02)
    async with _client(lambda request: httpx.Response(200, stream=stream)) as client:
        with pytest.raises(ApiError) as refused:
            await HttpReleaseFeed(FEED, client).latest()
    assert refused.value.code == "installation.version_source_unreachable"
    assert refused.value.status == 502
    # It was cut off while reading, rather than having read everything and then failed to parse.
    assert 0 < stream.read < 10_000


async def test_a_transport_error_is_the_same_one_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route to host", request=request)

    async with _client(handler) as client:
        with pytest.raises(ApiError) as refused:
            await HttpReleaseFeed(FEED, client).latest()
    assert refused.value.code == "installation.version_source_unreachable"
