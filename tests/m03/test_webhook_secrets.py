# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""oaf-triggers' four operations on M3's internal listener (oaf-api#429, ruling R24), over HTTP.

Every call goes to ``app.create_internal_app`` itself, through the kernel's adapter and the
declared ``VaultInternalV1``, as service ``triggers``: the three secret operations under a
forwarded ``session`` or ``api_key`` credential, and ``verify_webhook_signature`` with none. The
signed message is the ``oaf`` profile oaf-triggers#18 sends
(``v1:<timestamp>:<delivery key>:<body>``) and the signature the raw 32-byte HMAC its handler
decodes from ``v1=<hex>``; M3 treats both as opaque bytes.

Refusal codes are named in each test: a credential kind outside ``session``/``api_key`` is the
adapter's ``auth.credential_kind_not_accepted``; on replace and delete, another tenant's handle,
another endpoint's, a secret of another purpose and a deleted handle are all the vault's
``vault.secret_not_found``, the answer an id never issued gets. The signature check, which has no
credential, answers every one of those ``valid: false``, exactly as a wrong signature.
"""

import base64
import hashlib
import hmac
import logging
import uuid
from typing import Any

import httpx2 as httpx
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.testing.m03_vault import api_key
from sqlalchemy import text

from tests.m03.harness import RealVaultHarness
from tests.m03.test_internal import (
    TRIGGERS_TOKEN,
    Listener,
    _code,
    listener,
)

__all__ = ["listener"]

MESSAGE = b'v1:1763380000:dlv-7:{"order": 1}'


def _mac(value: str, message: bytes = MESSAGE) -> str:
    return base64.b64encode(hmac.new(value.encode(), message, hashlib.sha256).digest()).decode()


def _behalf(ctx: TenantContext) -> str:
    return f"{ctx.credential_hash.get_secret_value()};{ctx.tenant_id}"


async def _tenant(harness: RealVaultHarness) -> str:
    """A tenant with a key and the M2 row the listener's resolver reads."""
    tenant = await harness.tenant_with_key()
    async with harness.rooted() as conn:
        await conn.execute(
            text(
                "INSERT INTO m02_tenancy.tenants (id, name, kind, default_language, state) "
                "VALUES (:t, 'hooks', 'standard', 'en', 'active') ON CONFLICT (id) DO NOTHING"
            ),
            {"t": to_uuid(tenant, "ten")},
        )
    return tenant


async def _as_triggers(
    listener: Listener, operation: str, body: dict[str, Any], ctx: TenantContext | None = None
) -> httpx.Response:
    return await listener.call(
        operation,
        body,
        token=TRIGGERS_TOKEN,
        key=uuid.uuid4().hex,
        behalf=None if ctx is None else _behalf(ctx),
    )


async def _create(
    listener: Listener, ctx: TenantContext, endpoint: str, name: str, value: str
) -> str:
    response = await _as_triggers(
        listener,
        "create_webhook_secret",
        {
            "endpoint_id": endpoint,
            "name": name,
            "value": {"kind": "api_key", "fields": {"api_key": value}},
        },
        ctx,
    )
    assert response.status_code == 200, response.text
    # Metadata only: the value the caller sent is not in what comes back.
    assert value not in response.text
    return str(response.json()["id"])


async def _verify(
    listener: Listener, tenant: str | None, secret_id: str, endpoint: str, mac: str
) -> httpx.Response:
    """``tenant=None`` leaves the field out of the body, as oaf-triggers sends it."""
    body: dict[str, Any] = {
        "secret_id": secret_id,
        "endpoint_id": endpoint,
        "algorithm": "hmac-sha256",
        "message": base64.b64encode(MESSAGE).decode(),
        "signature": mac,
    }
    if tenant is not None:
        body["tenant_id"] = tenant
    return await _as_triggers(listener, "verify_webhook_signature", body)


def _valid(response: httpx.Response) -> bool:
    assert response.status_code == 200, response.text
    assert set(response.json()) == {"valid"}, "a yes or no, nothing else"
    return bool(response.json()["valid"])


async def test_create_verify_rotate_and_retire_over_the_listener(
    listener: Listener, harness: RealVaultHarness, caplog: pytest.LogCaptureFixture
) -> None:
    """oaf-triggers' whole life of a signing secret: create, verify, a wrong signature refused,
    rotation's new-commit-retire window in which both handles verify, and the retired handle
    answering ``valid: false`` once deleted, never an error, while the new one still verifies.

    Neither value appears in any log record or audit entry; the control is that both were served
    to the vault and verified in this test, so an empty scan is not a flow that never ran."""
    caplog.set_level(logging.DEBUG)
    tenant = await _tenant(harness)
    builder = await harness.context(tenant, "session", "builder")
    endpoint = str(uuid.uuid4())
    old = await _create(listener, builder, endpoint, "webhook-signing-a", "whsec-OLD-plant")

    assert _valid(await _verify(listener, tenant, old, endpoint, _mac("whsec-OLD-plant")))
    assert not _valid(await _verify(listener, tenant, old, endpoint, _mac("whsec-wrong")))
    # A signature over another message is wrong too: the message is what is signed.
    other = _mac("whsec-OLD-plant", MESSAGE + b" ")
    assert not _valid(await _verify(listener, tenant, old, endpoint, other))

    new = await _create(listener, builder, endpoint, "webhook-signing-b", "whsec-NEW-plant")
    assert _valid(await _verify(listener, tenant, old, endpoint, _mac("whsec-OLD-plant")))
    assert _valid(await _verify(listener, tenant, new, endpoint, _mac("whsec-NEW-plant")))

    deleted = await _as_triggers(
        listener, "delete_webhook_secret", {"endpoint_id": endpoint, "secret_id": old}, builder
    )
    assert deleted.status_code == 200, deleted.text
    gone = await _verify(listener, tenant, old, endpoint, _mac("whsec-OLD-plant"))
    assert not _valid(gone)
    assert _valid(await _verify(listener, tenant, new, endpoint, _mac("whsec-NEW-plant")))

    replaced = await _as_triggers(
        listener,
        "replace_webhook_secret",
        {
            "endpoint_id": endpoint,
            "secret_id": new,
            "value": {"kind": "api_key", "fields": {"api_key": "whsec-RE-plant"}},
        },
        builder,
    )
    assert replaced.status_code == 200, replaced.text
    assert "whsec-RE-plant" not in replaced.text
    assert not _valid(await _verify(listener, tenant, new, endpoint, _mac("whsec-NEW-plant")))
    assert _valid(await _verify(listener, tenant, new, endpoint, _mac("whsec-RE-plant")))

    traces = [r.getMessage() for r in caplog.records] + [repr(e) for e in harness.audit()]
    for value in ("whsec-OLD-plant", "whsec-NEW-plant", "whsec-RE-plant"):
        assert not [t for t in traces if value in t], value


async def test_a_handle_verifies_only_for_its_own_endpoint(
    listener: Listener, harness: RealVaultHarness
) -> None:
    tenant = await _tenant(harness)
    builder = await harness.context(tenant, "session", "builder")
    endpoint = str(uuid.uuid4())
    hook = await _create(listener, builder, endpoint, "webhook-signing", "whsec-plant")
    elsewhere = await _verify(listener, tenant, hook, str(uuid.uuid4()), _mac("whsec-plant"))
    assert not _valid(elsewhere)
    # A general secret with the same value and a bound handle that never existed: not found.
    admin = await harness.context(tenant, "session", "admin")
    general = await harness.vault.create_secret(admin, "plain", api_key("whsec-plant"))
    for handle in (general.id, "sec_00000000000000000000000000000000", "not-a-handle"):
        assert not _valid(await _verify(listener, tenant, handle, endpoint, _mac("whsec-plant"))), (
            handle
        )
    assert _valid(await _verify(listener, tenant, hook, endpoint, _mac("whsec-plant")))


async def test_another_tenants_handle_and_another_purpose_are_not_found(
    listener: Listener, harness: RealVaultHarness
) -> None:
    """Replace and delete reach one ``webhook_signing`` secret of the forwarded credential's tenant
    and nothing else; what they refuse is untouched afterwards."""
    mine, theirs = await _tenant(harness), await _tenant(harness)
    me = await harness.context(mine, "session", "builder")
    them = await harness.context(theirs, "session", "builder")
    endpoint = str(uuid.uuid4())
    their_hook = await _create(listener, them, endpoint, "webhook-signing", "whsec-theirs")
    admin = await harness.context(mine, "session", "admin")
    general = await harness.vault.create_secret(admin, "plain", api_key("sk-general"))
    value = {"kind": "api_key", "fields": {"api_key": "whsec-hijack"}}
    for handle in (their_hook, general.id):
        for operation, body in (
            (
                "replace_webhook_secret",
                {"endpoint_id": endpoint, "secret_id": handle, "value": value},
            ),
            ("delete_webhook_secret", {"endpoint_id": endpoint, "secret_id": handle}),
        ):
            response = await _as_triggers(listener, operation, body, me)
            assert (response.status_code, _code(response)) == (404, "vault.secret_not_found"), (
                operation,
                handle,
            )
    assert _valid(await _verify(listener, theirs, their_hook, endpoint, _mac("whsec-theirs")))
    assert (await harness.vault.get_secret_meta(admin, general.id)).last_rotated_at is None


@pytest.mark.parametrize("kind", ["job", "file_link", "run", "delegation"])
async def test_a_credential_other_than_session_or_api_key_is_refused(
    listener: Listener, harness: RealVaultHarness, kind: str
) -> None:
    tenant = await _tenant(harness)
    builder = await harness.context(tenant, "session", "builder")
    endpoint = str(uuid.uuid4())
    hook = await _create(listener, builder, endpoint, "webhook-signing", "whsec-plant")
    other = await harness.context(tenant, kind, "admin")  # type: ignore[arg-type]
    value = {"kind": "api_key", "fields": {"api_key": "whsec-other"}}
    for operation, body in (
        ("create_webhook_secret", {"endpoint_id": endpoint, "name": "w2", "value": value}),
        ("replace_webhook_secret", {"endpoint_id": endpoint, "secret_id": hook, "value": value}),
        ("delete_webhook_secret", {"endpoint_id": endpoint, "secret_id": hook}),
    ):
        response = await _as_triggers(listener, operation, body, other)
        assert response.status_code in (401, 403), (operation, response.text)
        assert _code(response) == "auth.credential_kind_not_accepted", operation
    assert _valid(await _verify(listener, tenant, hook, endpoint, _mac("whsec-plant")))


async def test_api_key_credential_is_admitted(
    listener: Listener, harness: RealVaultHarness
) -> None:
    tenant = await _tenant(harness)
    key = await harness.context(tenant, "api_key", "builder")
    endpoint = str(uuid.uuid4())
    hook = await _create(listener, key, endpoint, "webhook-signing", "whsec-plant")
    assert _valid(await _verify(listener, tenant, hook, endpoint, _mac("whsec-plant")))


async def test_verify_refuses_a_forwarded_credential(
    listener: Listener, harness: RealVaultHarness
) -> None:
    tenant = await _tenant(harness)
    builder = await harness.context(tenant, "session", "builder")
    endpoint = str(uuid.uuid4())
    hook = await _create(listener, builder, endpoint, "webhook-signing", "whsec-plant")
    body = {
        "tenant_id": tenant,
        "secret_id": hook,
        "endpoint_id": endpoint,
        "algorithm": "hmac-sha256",
        "message": base64.b64encode(MESSAGE).decode(),
        "signature": _mac("whsec-plant"),
    }
    response = await _as_triggers(listener, "verify_webhook_signature", body, builder)
    assert _code(response) == "auth.credential_kind_not_accepted", response.text


async def test_each_answered_check_is_in_the_access_log_and_a_refused_one_is_not(
    listener: Listener, harness: RealVaultHarness
) -> None:
    tenant = await _tenant(harness)
    builder = await harness.context(tenant, "session", "builder")
    endpoint = str(uuid.uuid4())
    hook = await _create(listener, builder, endpoint, "webhook-signing", "whsec-plant")
    await _verify(listener, tenant, hook, endpoint, _mac("whsec-plant"))
    await _verify(listener, tenant, hook, endpoint, _mac("whsec-wrong"))
    await _verify(listener, tenant, hook, str(uuid.uuid4()), _mac("whsec-plant"))
    reads = [(r.secret, r.service, r.reason) for r in harness.reads()]
    assert reads == [(hook, "oaf-triggers", "webhook_signature")] * 2


async def test_a_request_about_one_endpoint_cannot_change_anothers_secret(
    listener: Listener, harness: RealVaultHarness
) -> None:
    """Endpoint A's request naming endpoint B's handle, in the same tenant and under the same
    credential, is ``vault.secret_not_found`` on replace and delete, and B's secret still verifies
    with its own value afterwards. A's own handle is served."""
    tenant = await _tenant(harness)
    builder = await harness.context(tenant, "session", "builder")
    a, b = str(uuid.uuid4()), str(uuid.uuid4())
    hook_a = await _create(listener, builder, a, "webhook-signing-a", "whsec-A-plant")
    hook_b = await _create(listener, builder, b, "webhook-signing-b", "whsec-B-plant")
    value = {"kind": "api_key", "fields": {"api_key": "whsec-hijack"}}
    for operation, body in (
        ("replace_webhook_secret", {"endpoint_id": a, "secret_id": hook_b, "value": value}),
        ("delete_webhook_secret", {"endpoint_id": a, "secret_id": hook_b}),
    ):
        response = await _as_triggers(listener, operation, body, builder)
        assert (response.status_code, _code(response)) == (404, "vault.secret_not_found"), operation
    assert _valid(await _verify(listener, tenant, hook_b, b, _mac("whsec-B-plant")))
    served = await _as_triggers(
        listener,
        "replace_webhook_secret",
        {"endpoint_id": a, "secret_id": hook_a, "value": value},
        builder,
    )
    assert served.status_code == 200, served.text


async def test_every_non_match_is_the_same_false_as_a_wrong_signature(
    listener: Listener, harness: RealVaultHarness
) -> None:
    """With no credential the check must not say which handles exist: an unknown handle, a
    deleted one, another endpoint's, another tenant's, another purpose's and a wrong signature all
    answer exactly the same body."""
    mine, theirs = await _tenant(harness), await _tenant(harness)
    me = await harness.context(mine, "session", "builder")
    them = await harness.context(theirs, "session", "builder")
    endpoint, their_endpoint = str(uuid.uuid4()), str(uuid.uuid4())
    hook = await _create(listener, me, endpoint, "webhook-signing", "whsec-plant")
    gone = await _create(listener, me, endpoint, "webhook-signing-gone", "whsec-gone")
    deleted = await _as_triggers(
        listener, "delete_webhook_secret", {"endpoint_id": endpoint, "secret_id": gone}, me
    )
    assert deleted.status_code == 200, deleted.text
    their_hook = await _create(listener, them, their_endpoint, "webhook-signing", "whsec-theirs")
    admin = await harness.context(mine, "session", "admin")
    general = await harness.vault.create_secret(admin, "plain", api_key("whsec-plant"))
    good = _mac("whsec-plant")
    long_mac = base64.b64encode(b"\x00" * 65).decode()
    nil = "00000000-0000-0000-0000-000000000000"
    cases = {
        "wrong signature": (mine, hook, endpoint, _mac("whsec-wrong")),
        "empty signature": (mine, hook, endpoint, ""),
        "over-long signature": (mine, hook, endpoint, long_mac),
        "never issued": (mine, "sec_00000000000000000000000000000000", endpoint, good),
        "malformed handle": (mine, "not-a-handle", endpoint, good),
        "malformed endpoint": (mine, hook, "not-an-endpoint", good),
        "nil endpoint": (mine, hook, nil, good),
        "malformed tenant": ("not-a-tenant", hook, endpoint, good),
        "deleted": (mine, gone, endpoint, _mac("whsec-gone")),
        "another endpoint": (mine, hook, their_endpoint, good),
        # The tenant boundary: their handle at their own endpoint, under my tenant.
        "another tenant's, at its own endpoint": (
            mine,
            their_hook,
            their_endpoint,
            _mac("whsec-theirs"),
        ),
        "my handle under their tenant": (theirs, hook, endpoint, good),
        "another purpose": (mine, general.id, endpoint, good),
    }
    for why, (tenant, handle, at, mac) in cases.items():
        response = await _verify(listener, tenant, handle, at, mac)
        assert (response.status_code, response.json()) == (200, {"valid": False}), why
    # The controls: each secret verifies in its own tenant at its own endpoint.
    assert _valid(await _verify(listener, mine, hook, endpoint, good))
    theirs_ok = await _verify(listener, theirs, their_hook, their_endpoint, _mac("whsec-theirs"))
    assert _valid(theirs_ok)


async def test_a_secret_that_could_never_verify_is_not_stored(
    listener: Listener, harness: RealVaultHarness
) -> None:
    """Create and replace take a value of exactly one field, and create refuses the nil UUID as an
    endpoint: either would store a secret nothing can ever verify (review round 2)."""
    tenant = await _tenant(harness)
    builder = await harness.context(tenant, "session", "builder")
    endpoint = str(uuid.uuid4())
    hook = await _create(listener, builder, endpoint, "webhook-signing", "whsec-plant")
    two = {"kind": "key_value", "fields": {"a": "x", "b": "y"}}
    made = await _as_triggers(
        listener,
        "create_webhook_secret",
        {"endpoint_id": str(uuid.uuid4()), "name": "w2", "value": two},
        builder,
    )
    assert (made.status_code, _code(made)) == (400, "vault.invalid_secret_value"), made.text
    replaced = await _as_triggers(
        listener,
        "replace_webhook_secret",
        {"endpoint_id": endpoint, "secret_id": hook, "value": two},
        builder,
    )
    assert (replaced.status_code, _code(replaced)) == (400, "vault.invalid_secret_value")
    nil = await _as_triggers(
        listener,
        "create_webhook_secret",
        {
            "endpoint_id": "00000000-0000-0000-0000-000000000000",
            "name": "w3",
            "value": {"kind": "api_key", "fields": {"api_key": "x"}},
        },
        builder,
    )
    assert nil.status_code == 422, nil.text
    # In process too, where no model stands in front of the vault.
    nil_in_process = harness.as_service("oaf-triggers").create_webhook_secret(
        builder, "00000000-0000-0000-0000-000000000000", "w4", api_key("x")
    )
    with pytest.raises(ApiError) as refused:
        await nil_in_process
    assert refused.value.code == "request.validation"
    assert _valid(await _verify(listener, tenant, hook, endpoint, _mac("whsec-plant")))


async def test_with_no_tenant_the_handle_bound_to_its_endpoint_is_the_check(
    listener: Listener, harness: RealVaultHarness
) -> None:
    """oaf-triggers sends no tenant (A79 never answers one), so the vault must work without it:
    each tenant's secret verifies at its own endpoint and nowhere else, a wrong MAC is still
    ``False``, and a tenant, when given, still refuses another tenant's handle."""
    mine, theirs = await _tenant(harness), await _tenant(harness)
    me = await harness.context(mine, "session", "builder")
    them = await harness.context(theirs, "session", "builder")
    a, b = str(uuid.uuid4()), str(uuid.uuid4())
    my_hook = await _create(listener, me, a, "webhook-signing", "whsec-mine")
    their_hook = await _create(listener, them, b, "webhook-signing", "whsec-theirs")
    verify = harness.as_service("oaf-triggers").verify_webhook_signature

    def mac(value: str) -> bytes:
        return hmac.new(value.encode(), MESSAGE, hashlib.sha256).digest()

    assert await verify(my_hook, a, "hmac-sha256", MESSAGE, mac("whsec-mine"))
    assert await verify(their_hook, b, "hmac-sha256", MESSAGE, mac("whsec-theirs"))
    assert not await verify(my_hook, b, "hmac-sha256", MESSAGE, mac("whsec-mine"))
    assert not await verify(their_hook, a, "hmac-sha256", MESSAGE, mac("whsec-theirs"))
    assert not await verify(my_hook, a, "hmac-sha256", MESSAGE, mac("whsec-wrong"))
    tenant_given = verify(
        their_hook, b, "hmac-sha256", MESSAGE, mac("whsec-theirs"), tenant_id=mine
    )
    assert not await tenant_given


async def test_with_no_tenant_on_the_wire_the_listener_verifies_by_handle_and_endpoint(
    listener: Listener, harness: RealVaultHarness
) -> None:
    """The same check over HTTP: a body with no ``tenant_id`` field (oaf-kernel#162 made it
    optional) is answered, never refused as malformed. Each tenant's handle verifies at its own
    endpoint only, a wrong MAC is ``False``, and a given tenant still refuses another's handle."""
    mine, theirs = await _tenant(harness), await _tenant(harness)
    me = await harness.context(mine, "session", "builder")
    them = await harness.context(theirs, "session", "builder")
    a, b = str(uuid.uuid4()), str(uuid.uuid4())
    my_hook = await _create(listener, me, a, "webhook-signing", "whsec-mine")
    their_hook = await _create(listener, them, b, "webhook-signing", "whsec-theirs")

    assert _valid(await _verify(listener, None, my_hook, a, _mac("whsec-mine")))
    assert _valid(await _verify(listener, None, their_hook, b, _mac("whsec-theirs")))
    assert not _valid(await _verify(listener, None, my_hook, b, _mac("whsec-mine")))
    assert not _valid(await _verify(listener, None, their_hook, a, _mac("whsec-theirs")))
    assert not _valid(await _verify(listener, None, my_hook, a, _mac("whsec-wrong")))
    assert not _valid(await _verify(listener, mine, their_hook, b, _mac("whsec-theirs")))
