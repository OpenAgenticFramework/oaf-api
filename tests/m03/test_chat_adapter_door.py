# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M3's ``ChatAdapterSecrets`` door, against the real vault (oaf-api#63; P4S-31).

The M13 suite runs over the kernel's fake vault, so the real door is pinned here: M13 alone may
write a ``chat_adapter`` secret; the row is absent from every public operation and from
``use_secret`` under any other module, by the answer a missing id gets; the reserved name cannot be
taken through the public path; and the door deletes its own rows and no others.
"""

import pytest
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import PageParams
from pydantic import SecretStr

from oaf_api.m03_vault.vault import CHAT_ADAPTER_NAME_PREFIX
from tests.m03.harness import RealVaultHarness


def _value(secret: str = "PLANTED-MM-DOOR") -> SecretValue:
    return SecretValue(kind="api_key", fields={"api_key": SecretStr(secret)})


async def _admin(harness: RealVaultHarness):  # type: ignore[no-untyped-def]
    return await harness.context(await harness.tenant_with_key(), "session", "admin")


async def test_only_m13_opens_the_door(harness: RealVaultHarness) -> None:
    ctx = await _admin(harness)
    for module in ("M4", "M5", "M11", "M12"):
        with pytest.raises(ApiError) as refused:
            await harness.for_module(module).create_chat_adapter_secret(ctx, "mattermost", _value())
        assert refused.value.code == "vault.service_not_allowed", module
    made = await harness.for_module("M13").create_chat_adapter_secret(ctx, "mattermost", _value())
    assert made.name == f"{CHAT_ADAPTER_NAME_PREFIX}mattermost"
    used = await harness.for_module("M13").use_secret(ctx, made.id, "chat_delivery")
    assert used.fields["api_key"].get_secret_value() == "PLANTED-MM-DOOR"


async def test_a_chat_token_is_absent_from_every_public_operation_and_other_modules(
    harness: RealVaultHarness,
) -> None:
    ctx = await _admin(harness)
    token = await harness.for_module("M13").create_chat_adapter_secret(ctx, "mattermost", _value())
    v = harness.vault
    assert token.id not in {s.id for s in (await v.list_secrets(ctx, PageParams())).items}
    for call in (
        v.get_secret_meta(ctx, token.id),
        v.update_secret_meta(ctx, token.id, name="renamed"),
        v.replace_secret_value(ctx, token.id, _value("PLANTED-OTHER")),
        v.delete_secret(ctx, token.id),
        harness.for_module("M4").use_secret(ctx, token.id, "key_test"),
        harness.for_module("M5").use_secret(ctx, token.id, "connection_test"),
    ):
        with pytest.raises(ApiError) as raised:
            await call
        assert raised.value.code == "vault.secret_not_found"


async def test_the_reserved_name_cannot_be_taken_publicly(harness: RealVaultHarness) -> None:
    ctx = await _admin(harness)
    with pytest.raises(ApiError) as raised:
        await harness.vault.create_secret(ctx, f"{CHAT_ADAPTER_NAME_PREFIX}mattermost", _value())
    assert (raised.value.code, raised.value.details.get("field")) == ("request.validation", "name")
    # The control: an ordinary secret is still made, and the door does not delete it.
    plain = await harness.vault.create_secret(ctx, "ordinary", _value())
    with pytest.raises(ApiError) as other:
        await harness.for_module("M13").delete_chat_adapter_secret(ctx, plain.id)
    assert other.value.code == "vault.secret_not_found"
    assert (await harness.vault.get_secret_meta(ctx, plain.id)).name == "ordinary"


async def test_the_door_deletes_its_own_token(harness: RealVaultHarness) -> None:
    ctx = await _admin(harness)
    door = harness.for_module("M13")
    token = await door.create_chat_adapter_secret(ctx, "mattermost", _value())
    await door.delete_chat_adapter_secret(ctx, token.id)
    with pytest.raises(ApiError) as gone:
        await door.use_secret(ctx, token.id, "chat_delivery")
    assert gone.value.code == "vault.secret_not_found"
    # The name is free again: a new token under a new URL is a new secret.
    again = await door.create_chat_adapter_secret(ctx, "mattermost", _value("PLANTED-MM-2"))
    assert again.id != token.id


async def test_an_orphan_under_the_door_name_is_replaced_not_blocking(
    harness: RealVaultHarness,
) -> None:
    """A token M13 stored but never recorded (a configure that failed between the two writes)
    holds the door's name; the next create deletes it rather than failing on the name."""
    ctx = await _admin(harness)
    door = harness.for_module("M13")
    orphan = await door.create_chat_adapter_secret(ctx, "mattermost", _value("PLANTED-ORPHAN"))
    fresh = await door.create_chat_adapter_secret(ctx, "mattermost", _value("PLANTED-MM-NEW"))
    assert fresh.id != orphan.id
    with pytest.raises(ApiError) as gone:
        await door.use_secret(ctx, orphan.id, "chat_delivery")
    assert gone.value.code == "vault.secret_not_found"
    used = await door.use_secret(ctx, fresh.id, "chat_delivery")
    assert used.fields["api_key"].get_secret_value() == "PLANTED-MM-NEW"


async def test_a_run_reads_the_chat_token_through_m13s_door_and_nothing_else(
    harness: RealVaultHarness,
) -> None:
    """oaf-kernel#231: M13 delivers under the run that owns a pending action, and reads the chat
    token through its own door. ``use_secret`` still refuses a run; the run door reads the
    ``chat_adapter`` secret for M13 only, and any other secret of the tenant answers as a missing
    id, so a run cannot read a provider key or an ordinary secret through it."""
    tenant = await harness.tenant_with_key()
    admin = await harness.context(tenant, "session", "admin")
    run = await harness.context(tenant, "run")
    door = harness.for_module("M13")
    token = await door.create_chat_adapter_secret(admin, "mattermost", _value())
    plain = await harness.vault.create_secret(admin, "ordinary", _value("PLANTED-PLAIN"))
    # The control: the run reads the chat token.
    read = await door.use_chat_adapter_secret(run, token.id)
    assert read.fields["api_key"].get_secret_value() == "PLANTED-MM-DOOR"
    # Not an ordinary secret, through the same door.
    with pytest.raises(ApiError) as other:
        await door.use_chat_adapter_secret(run, plain.id)
    assert other.value.code == "vault.secret_not_found"
    # Not under any other module, and not under any other credential kind.
    for module in ("M4", "M5", "M11", "M12"):
        with pytest.raises(ApiError) as refused:
            await harness.for_module(module).use_chat_adapter_secret(run, token.id)
        assert refused.value.code == "vault.service_not_allowed", module
    with pytest.raises(ApiError) as session:
        await door.use_chat_adapter_secret(admin, token.id)
    assert session.value.code == "auth.credential_kind_not_accepted"
    # And ``use_secret`` still admits no run.
    with pytest.raises(ApiError) as plain_door:
        await door.use_secret(run, token.id, "chat_delivery")
    assert plain_door.value.code == "auth.credential_kind_not_accepted"
