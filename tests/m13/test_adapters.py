# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The Mattermost adapter and channel verification against the real database (oaf-api#63).

The suite's channel and adapter names run in ``tests/contract/test_m13_real.py``. These are the
ones it does not say: every adapter call goes through ``M10.proxy_fetch`` and carries the token in
``injected_headers`` only, the public document never offers the token back, a code verifies only
its own channel for its own member, and a channel row holds a hash and never the code.
"""

import asyncio
import json
from pathlib import Path

import pytest
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid

from oaf_api.m13_observability.notify import code_hash
from tests.dbsupport import admin
from tests.m13.harness import RealObservabilityHarness

TOKEN = "PLANTED-MM-TOKEN-1"
_DOCUMENT = Path(__file__).resolve().parents[2] / "openapi" / "v1.json"


def _sent_code(harness: RealObservabilityHarness, address: str) -> str:
    [message] = harness.chat_messages(address)[-1:]
    return next(word for word in message.split() if word.isdigit() and len(word) == 6)


async def _configured(harness: RealObservabilityHarness):  # type: ignore[no-untyped-def]
    admin = await harness.member("a", "admin", f"{new_id('usr')}@example.test")
    await harness.configure_mattermost(admin, "https://chat-a.example/", TOKEN)
    return admin


async def test_adapter_calls_go_through_proxy_fetch(harness: RealObservabilityHarness) -> None:
    """The token check is one call, a code is four, and each went through the proxy with the
    token in ``injected_headers`` (the stub refuses one in ``headers``) to the saved URL, whose
    trailing slash was dropped when it was saved."""
    await _configured(harness)
    assert harness.chat.route_kinds == ["key_test"]
    ana = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
    await harness.add_channel(ana, "mattermost", "ana")
    assert len(harness.chat.route_kinds) == 5
    assert set(harness.chat.route_kinds) == {"key_test"}
    assert set(harness.chat_requests()) == {("https://chat-a.example", TOKEN)}
    assert len(harness.chat_messages("ana")) == 1


async def test_a_refused_send_leaves_no_channel_and_no_count(
    harness: RealObservabilityHarness,
) -> None:
    admin = await _configured(harness)
    ana = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
    await harness.reject_chat_token(TOKEN)
    with pytest.raises(ApiError) as down:
        await harness.add_channel(ana, "mattermost", "ana")
    assert down.value.code == "platform.unavailable"
    assert harness.stored_rows().count("notification_channels=") == 0
    assert harness.stored_rows().count("verification_sends=") == 0
    del admin


async def test_bot_token_never_returned(harness: RealObservabilityHarness) -> None:
    admin = await _configured(harness)
    for shown in (
        await harness.get_mattermost(admin),
        await harness.configure_mattermost(admin, "https://chat-a.example", None),
    ):
        assert set(shown) == {"server_url", "configured", "configured_at"}
        assert TOKEN not in repr(shown)
    schemas = json.loads(_DOCUMENT.read_text())["components"]["schemas"]
    assert set(schemas["MattermostAdapter"]["properties"]) == {
        "server_url",
        "configured",
        "configured_at",
    }
    token = schemas["MattermostAdapterUpdate"]["properties"]["bot_token"]["anyOf"][0]
    assert token.get("writeOnly") is True


async def test_a_code_verifies_only_its_own_channel_for_its_own_member(
    harness: RealObservabilityHarness,
) -> None:
    await _configured(harness)
    ana = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
    bo = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
    first = await harness.add_channel(ana, "mattermost", "ana")
    first_code = _sent_code(harness, "ana")
    second = await harness.add_channel(ana, "mattermost", "ana-two")
    # Another member cannot verify (or even see) Ana's channel, with the right code.
    with pytest.raises(ApiError) as foreign:
        await harness.verify_channel(bo, first.id, first_code)
    assert foreign.value.code == "notify.channel_not_found"
    with pytest.raises(ApiError) as removed:
        await harness.notifications.remove_my_notification_channel(bo, first.id)
    assert removed.value.code == "notify.channel_not_found"
    # The first channel's code does not verify the second.
    second_code = _sent_code(harness, "ana-two")
    if second_code != first_code:
        with pytest.raises(ApiError) as crossed:
            await harness.verify_channel(ana, second.id, first_code)
        assert crossed.value.code == "notify.verification_failed"
    assert (await harness.verify_channel(ana, first.id, first_code)).verified_at is not None
    assert (await harness.verify_channel(ana, second.id, second_code)).verified_at is not None


async def test_a_channel_row_holds_the_hash_and_never_the_code(
    harness: RealObservabilityHarness,
) -> None:
    await _configured(harness)
    ana = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
    channel = await harness.add_channel(ana, "mattermost", "ana")
    code = _sent_code(harness, "ana")
    rows = harness.stored_rows()
    assert code_hash(to_uuid(channel.id, "nch"), code) in rows  # the read sees the row
    assert f"'{code}'" not in rows
    await harness.verify_channel(ana, channel.id, code)
    assert code_hash(to_uuid(channel.id, "nch"), code) not in harness.stored_rows()


async def test_channels_are_a_session_s_own(harness: RealObservabilityHarness) -> None:
    await _configured(harness)
    key = await harness.context("a", "api_key", "admin")
    for call in (
        harness.add_channel(key, "mattermost", "ana"),
        harness.verify_channel(key, new_id("nch"), "000000"),
    ):
        with pytest.raises(ApiError) as kind:
            await call
        assert kind.value.code == "auth.credential_kind_not_accepted"


async def test_an_http_server_url_is_refused_and_nothing_is_sent(
    harness: RealObservabilityHarness,
) -> None:
    """https only: a bot token never crosses the network in clear, and there is no setting that
    relaxes it. Refused before the token is checked, so nothing left over the proxy."""
    admin = await harness.member("a", "admin", f"{new_id('usr')}@example.test")
    for url in ("http://chat-a.example", "HTTP://chat-a.example/"):
        with pytest.raises(ApiError) as refused:
            await harness.configure_mattermost(admin, url, TOKEN)
        assert (refused.value.code, refused.value.details.get("field")) == (
            "request.validation",
            "server_url",
        )
    assert harness.chat_requests() == []
    assert harness.chat_secret_ids() == []
    assert (await harness.get_mattermost(admin))["configured"] is False


async def test_a_failed_settings_write_leaves_no_secret_and_a_retry_succeeds(
    harness: RealObservabilityHarness,
) -> None:
    """The row write fails after M3 stored the token: the new secret is deleted with it, so the
    door's name is free and the next configure is not blocked by an orphan."""
    admin = await harness.member("a", "admin", f"{new_id('usr')}@example.test")
    harness.su.execute(
        "ALTER TABLE m13_observability.mattermost_settings "
        "ADD CONSTRAINT planted_refusal CHECK (false) NOT VALID"
    )
    with pytest.raises(Exception):  # noqa: B017 -- the database's refusal, whatever its class
        await harness.configure_mattermost(admin, "https://chat-a.example", TOKEN)
    assert harness.chat_secret_ids() == []
    assert (await harness.get_mattermost(admin))["configured"] is False
    harness.su.execute(
        "ALTER TABLE m13_observability.mattermost_settings DROP CONSTRAINT planted_refusal"
    )
    assert (await harness.configure_mattermost(admin, "https://chat-a.example", TOKEN))[
        "configured"
    ]
    assert len(harness.chat_secret_ids()) == 1


async def test_a_verify_that_waited_on_the_row_past_the_expiry_is_late(
    harness: RealObservabilityHarness,
) -> None:
    """The expiry is read against the clock after the row lock is held, not the transaction's
    start: a verify blocked on the row while the code expired answers expired."""
    await _configured(harness)
    ana = await harness.member("a", "builder", f"{new_id('usr')}@example.test")
    channel = await harness.add_channel(ana, "mattermost", "ana")
    code = _sent_code(harness, "ana")
    row = to_uuid(channel.id, "nch")
    harness.su.execute(
        "UPDATE m13_observability.notification_channels "
        "SET verification_expires_at = clock_timestamp() + interval '2 seconds' WHERE id = %s",
        (row,),
    )
    holder = admin(harness.database)
    holder.autocommit = False
    try:
        holder.execute(
            "SELECT 1 FROM m13_observability.notification_channels WHERE id = %s FOR UPDATE",
            (row,),
        )
        waiting = asyncio.create_task(harness.verify_channel(ana, channel.id, code))
        await asyncio.sleep(3.5)
        assert not waiting.done()  # it is blocked on the row, its transaction already begun
        holder.rollback()
        with pytest.raises(ApiError) as late:
            await waiting
        assert late.value.code == "notify.verification_expired"
    finally:
        holder.close()
