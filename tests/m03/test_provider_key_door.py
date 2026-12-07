# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The provider-key door's refusals, pinned by **which** check refuses (oaf-api#188).

The kernel's M03 suite asserts that public create refuses the `provider_key` purpose and the
reserved `provider:` name, and it asserts the error *code*. It cannot tell which check produced it,
and that turns out to matter: **a mutation removing the purpose refusal leaves the suite green.**

With the purpose check gone, a caller passing `purpose="provider_key"` with a `bound_ref` is still
refused — by the next check down, `(purpose == "webhook_signing") != (bound_ref is not None)` — and
with no `bound_ref` it is refused by the table's own
`CHECK ((purpose IN ('webhook_signing', 'provider_key')) = (bound_ref IS NOT NULL))`. So the door is
defended three deep and the outermost defence is untested: the suite's assertion is satisfied by a
rule about `bound_ref` that has nothing to say about provider keys.

These tests assert the `details.field` each refusal names, which is the one thing that distinguishes
them, and the ordinary-name control is here too so that a create refusing *everything* cannot pass
them.
"""

import pytest
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.errors import ApiError
from pydantic import SecretStr

from oaf_api.m03_vault.vault import PROVIDER_KEY_PURPOSE, PROVIDER_NAME_PREFIX
from tests.m03.harness import RealVaultHarness

PROVIDER_ID = "prv_0190c0de000070008000000000000001"


def _value(secret: str = "sk-PLANT-door") -> SecretValue:
    return SecretValue(kind="api_key", fields={"api_key": SecretStr(secret)})


async def _admin(harness: RealVaultHarness):  # type: ignore[no-untyped-def]
    return await harness.context(await harness.tenant_with_key(), "session", "admin")


async def test_the_purpose_refusal_names_the_purpose_and_not_the_binding(
    harness: RealVaultHarness,
) -> None:
    """The mutation this test exists for: delete create's purpose check and it must fail.

    A `bound_ref` is supplied deliberately. Without one the request is refused by the binding rule
    or by the table constraint, and either would satisfy an assertion on the code alone — which is
    exactly how the contract suite stayed green with the purpose check removed.
    """
    ctx = await _admin(harness)
    with pytest.raises(ApiError) as raised:
        await harness.vault.create_secret(
            ctx,
            "mine",
            _value(),
            purpose=PROVIDER_KEY_PURPOSE,  # type: ignore[arg-type]
            bound_ref=PROVIDER_ID,
        )
    assert raised.value.code == "request.validation"
    assert raised.value.details.get("field") == "purpose", (
        "refused for the wrong reason: the purpose check is gone and the binding rule caught it"
    )


async def test_the_reserved_name_refusal_names_the_name(harness: RealVaultHarness) -> None:
    """A reserved name with no purpose and no binding: nothing else in create can refuse it."""
    ctx = await _admin(harness)
    with pytest.raises(ApiError) as raised:
        await harness.vault.create_secret(ctx, f"{PROVIDER_NAME_PREFIX}{PROVIDER_ID}", _value())
    assert raised.value.code == "request.validation"
    assert raised.value.details.get("field") == "name"


async def test_an_ordinary_name_and_purpose_are_still_accepted(
    harness: RealVaultHarness,
) -> None:
    """The control that stops the two tests above passing against a create that refuses everything.

    Also the one that makes the prefix a *prefix*: a name merely containing `provider:` later on,
    or one that stops a character short of it, is an ordinary name.
    """
    ctx = await _admin(harness)
    for name in ("ordinary", "provider", "my provider: key", "providerx:1"):
        made = await harness.vault.create_secret(ctx, name, _value())
        assert made.name == name
        assert (await harness.vault.get_secret_meta(ctx, made.id)).name == name


async def test_a_provider_key_is_absent_from_every_public_operation_by_the_same_answer(
    harness: RealVaultHarness,
) -> None:
    """One predicate hides the row, so every public operation must answer alike.

    The suite checks list, get, update, replace and delete separately. This checks they give the
    *same* code, which is what makes the row indistinguishable from one that never existed — a
    different answer from any one of them would be an oracle for which providers a tenant has.
    """
    ctx = await _admin(harness)
    key = await harness.for_module("M4").create_provider_key_secret(ctx, PROVIDER_ID, _value())
    v = harness.vault
    calls = (
        v.get_secret_meta(ctx, key.id),
        v.update_secret_meta(ctx, key.id, name="renamed"),
        v.replace_secret_value(ctx, key.id, _value("sk-PLANT-other")),
        v.delete_secret(ctx, key.id),
    )
    for call in calls:
        with pytest.raises(ApiError) as raised:
            await call
        assert raised.value.code == "vault.secret_not_found"
    # And it is still M4's, unchanged by any of the four attempts above.
    used = await harness.for_module("M4").use_secret(ctx, key.id, "key_test")
    assert used.fields["api_key"].get_secret_value() == "sk-PLANT-door"


async def test_the_reserved_name_cannot_be_squatted_by_renaming(
    harness: RealVaultHarness,
) -> None:
    """A review round found this, and it was reproduced before it was fixed.

    With the reserved-name check on create alone, a tenant admin could make an ordinary secret and
    rename it into the door's space. That **squatted** the name, so M4's door then answered
    ``vault.secret_name_taken`` and that provider could never store a key — a denial of provider
    creation available to any admin who can guess a `prv_` id.
    """
    ctx = await _admin(harness)
    mine = await harness.vault.create_secret(ctx, "ordinary", _value())
    with pytest.raises(ApiError) as raised:
        await harness.vault.update_secret_meta(
            ctx, mine.id, name=f"{PROVIDER_NAME_PREFIX}{PROVIDER_ID}"
        )
    assert raised.value.code == "request.validation"
    assert raised.value.details.get("field") == "name"
    # The door still works, which is the half that was broken.
    made = await harness.for_module("M4").create_provider_key_secret(ctx, PROVIDER_ID, _value())
    assert made.name == f"{PROVIDER_NAME_PREFIX}{PROVIDER_ID}"


async def test_a_rename_gives_the_same_answer_whether_or_not_the_key_exists(
    harness: RealVaultHarness,
) -> None:
    """The other half: ``UNIQUE (tenant_id, name)`` made the rename an existence oracle.

    Before the fix the rename succeeded when no key existed and answered
    ``vault.secret_name_taken`` when one did, so a caller learned which providers a tenant had by
    renaming a secret of their own. The two cases must now be indistinguishable — same code, same
    field — which is why both are asserted here in one test rather than apart.
    """
    answers = []
    for key_exists in (False, True):
        ctx = await _admin(harness)
        if key_exists:
            await harness.for_module("M4").create_provider_key_secret(
                ctx, PROVIDER_ID, _value("sk-PLANT-exists")
            )
        mine = await harness.vault.create_secret(ctx, "ordinary", _value())
        with pytest.raises(ApiError) as raised:
            await harness.vault.update_secret_meta(
                ctx, mine.id, name=f"{PROVIDER_NAME_PREFIX}{PROVIDER_ID}"
            )
        answers.append((raised.value.code, raised.value.details.get("field")))
    assert answers[0] == answers[1], f"the rename is an existence oracle: {answers}"
    assert answers[0] == ("request.validation", "name")


async def test_an_ordinary_rename_still_works(harness: RealVaultHarness) -> None:
    """The control for the two above: a refusal of every rename would pass them both."""
    ctx = await _admin(harness)
    mine = await harness.vault.create_secret(ctx, "ordinary", _value())
    assert (await harness.vault.update_secret_meta(ctx, mine.id, name="renamed")).name == "renamed"
