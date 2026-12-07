# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``/internal/m03/v1/...``: the four declared operations, over HTTP, against the real vault.

Every call here goes through ``InternalListener.mount`` and the kernel's internal-call adapter,
against the **declared** ``VaultInternalV1``. Two deliberate choices about that:

* **No probe contract and no local Protocol.** A test-local copy of a contract's shape is what hid
  the missing M03 declaration for two tickets (oaf-api#103), so these tests import the declaration
  and would fail if it changed under them. ``test_every_declared_operation_is_mounted`` walks
  ``declared_operations`` rather than listing paths, so an operation added to the contract and not
  to the implementation fails here instead of being quietly unserved.
* **The production process is what is under test** (oaf-api#281). Every call but one goes to
  ``app.create_internal_app`` itself, built from ``Settings`` the way a deployment configures it --
  the master-key volume, M3's service login and ``oaf_notify``'s -- and served through its own
  lifespan, which runs the vault's boot check. So a pass here says the deployed listener serves the
  four operations, not only that ``m03_vault.internal.mount`` would if somebody called it; before
  oaf-api#281 nobody did, and this file passed against a router the process never built.

  **The one exception** is ``test_a_retried_signup_call_creates_one_key_not_two``, which uses
  ``router_listener``: the bare listener app with the harness's key worker and audit list. In the
  process, ``create_tenant_key_for_signup`` commits the key and then answers 503, because the
  production sign-up audit sink refuses the key's tenant-scope entry while that stream is unruled
  (contract M03 section 2). So deduplication of that operation is asserted only on the bare-router
  wiring, not on the process -- see the fixture's docstring.

The four operations are installation-scope (``kinds=None``), so no credential is ever forwarded and
no tenant is ever derived. The forwarded-credential test asserts the adapter's own refusal code,
which M1's real resolver never answers, so a credential that reached the resolver would fail there.

Refusal codes are the adapter's own and are named in each test: a caller outside the declared set is
``auth.forbidden``, a forwarded credential on these operations is
``auth.credential_kind_not_accepted``, and a purpose outside the declared ``Literal`` is a 422 from
validation. Only the stored-purpose restriction is the callee's, and that one is
``vault.service_not_allowed``.
"""

import base64
import hashlib
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx2 as httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.contracts.m03_vault import VaultInternalV1
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.internal.contract import contract_id, declared_operations
from oaf_kernel.internal.http import ForwardedCall
from oaf_kernel.internal.identity import AUTHORIZATION, IDEMPOTENCY_KEY, ON_BEHALF_OF, SOURCE
from oaf_kernel.testing.m03_vault import api_key, refusal
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

from oaf_api.app import create_internal_app
from oaf_api.internal_app import build_internal_app
from oaf_api.m03_vault import internal as m03_internal
from oaf_api.settings import Settings
from tests.dbsupport import Install
from tests.m03.harness import RealVaultHarness

AUTH_TOKEN = "probe-auth-service-token-0123456789"
OTHER_TOKEN = "probe-runner-service-token-0123456789"
# The bare service identities of ADR 0020 point 3, which is what oaf.service_identities stores.
# The declared caller set is {"auth"}, so "runner" is a real identity that is not this contract's.
AUTH_SERVICE = "auth"
OTHER_SERVICE = "runner"
# M9's identity, the one caller of ``revoke_minted_for_run`` (oaf-kernel#150).
ORCHESTRATOR_TOKEN = "probe-orch-service-token-0123456789"
ORCHESTRATOR_SERVICE = "orchestrator"
# oaf-triggers' identity, the one caller of its four signing-secret operations (oaf-api#429).
TRIGGERS_TOKEN = "probe-triggers-service-token-0123456789"
TRIGGERS_SERVICE = "triggers"
BASE = f"/internal/{contract_id(VaultInternalV1).module}/v{contract_id(VaultInternalV1).major}"


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def listener_settings(harness: RealVaultHarness, *, notify: bool = True) -> Settings:
    """The internal listener's settings as a deployment gives them: the API's own login, the
    master-key volume, and M3's two further logins from their password files."""
    secrets: Path = harness.install.secrets_dir
    return Settings(
        env="dev",
        database_url=SecretStr(harness.install.url("oaf_app", harness.database)),
        master_key_dir=harness.key_dir,
        vault_service_password_file=secrets / "oaf_vault_service.password",
        notify_password_file=(secrets / "oaf_notify.password") if notify else None,
    )


class Listener:
    """``create_internal_app`` itself, over the harness's database and key volume."""

    def __init__(self, harness: RealVaultHarness, app: FastAPI) -> None:
        self.harness = harness
        self.app = app

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app), base_url="http://internal.test"
        )

    async def call(
        self,
        operation: str,
        body: dict[str, Any],
        *,
        token: str = AUTH_TOKEN,
        key: str | None = None,
        behalf: str | None = None,
    ) -> httpx.Response:
        headers = {AUTHORIZATION: f"Service {token}", SOURCE: "system"}
        if key is not None:
            headers[IDEMPOTENCY_KEY] = key
        if behalf is not None:
            headers[ON_BEHALF_OF] = behalf
        async with self.client() as client:
            return await client.post(f"{BASE}/{operation}", json=body, headers=headers)


def _trigger_bodies() -> dict[str, dict[str, Any]]:
    """A well-formed body for each of oaf-triggers' four operations (oaf-api#429)."""
    value = {"kind": "api_key", "fields": {"api_key": "whsec-probe"}}
    return {
        "create_webhook_secret": {
            "endpoint_id": str(uuid.uuid4()),
            "name": "webhook-signing-probe",
            "value": value,
        },
        "replace_webhook_secret": {
            "endpoint_id": str(uuid.uuid4()),
            "secret_id": new_id("sec"),
            "value": value,
        },
        "delete_webhook_secret": {"endpoint_id": str(uuid.uuid4()), "secret_id": new_id("sec")},
        "verify_webhook_signature": {
            "tenant_id": new_id("ten"),
            "secret_id": new_id("sec"),
            "endpoint_id": str(uuid.uuid4()),
            "algorithm": "hmac-sha256",
            "message": base64.b64encode(b"v1:0::{}").decode(),
            "signature": base64.b64encode(b"\x00" * 32).decode(),
        },
    }


def _code(response: httpx.Response) -> str:
    """The error code a refusal carries, so a test names what it saw rather than only a status."""
    body = response.json()
    return str(body.get("error", {}).get("code", body))


async def register_services(harness: RealVaultHarness) -> None:
    async with harness.rooted() as conn:
        for service, token in (
            (AUTH_SERVICE, AUTH_TOKEN),
            (OTHER_SERVICE, OTHER_TOKEN),
            (ORCHESTRATOR_SERVICE, ORCHESTRATOR_TOKEN),
            (TRIGGERS_SERVICE, TRIGGERS_TOKEN),
        ):
            await conn.execute(
                text("INSERT INTO oaf.service_identities (service, token_hash) VALUES (:s, :h)"),
                {"s": service, "h": _sha256(token)},
            )


async def _resolver_that_must_not_run(_: AsyncConnection, __: ForwardedCall) -> Any:
    raise AssertionError("an installation-scope operation resolved a credential context")


@pytest.fixture
async def router_listener(harness: RealVaultHarness) -> AsyncIterator[Listener]:
    """M3's production ``mount`` on a bare internal app, over the harness's vault and key worker.

    For the one test that cannot use the process: deduplication of ``create_tenant_key_for_signup``
    needs the callee to answer 200, and in the process a **sign-up** key's audit entry has no
    stream yet (contract M03 section 2 leaves it unruled; ``app.signup_key_audit`` refuses it with
    503 after the key has committed). The harness's key worker records into a list instead. The
    operation is still reached through the process in ``test_every_declared_operation_is_mounted``.
    """
    await register_services(harness)
    app = build_internal_app(
        Settings(database_url=None, database_password_file=None, env="dev"),
        engine=harness.app,
        context_resolver=_resolver_that_must_not_run,
        cache_refresh_for=None,
    )
    m03_internal.mount(app.state.internal, vault=harness.real, signup=harness.keys)
    yield Listener(harness, app)


@pytest.fixture
async def listener(harness: RealVaultHarness) -> AsyncIterator[Listener]:
    await register_services(harness)
    app = create_internal_app(listener_settings(harness))
    async with app.router.lifespan_context(app):
        yield Listener(harness, app)


async def test_every_declared_operation_is_mounted(listener: Listener) -> None:
    """Walk the contract, do not list the paths.

    An operation added to ``VaultInternalV1`` and not to the implementation would otherwise be
    unserved with nothing failing. A 404 here means the path space and the declaration disagree;
    any other status means the operation is mounted, which is all this asserts.
    """
    for operation in declared_operations(VaultInternalV1):
        response = await listener.call(operation.name, {}, key=uuid.uuid4().hex)
        assert response.status_code != 404, f"{operation.name} is declared and not mounted"


async def test_sign_in_provider_secret_is_served_and_another_stored_purpose_is_refused(
    listener: Listener, harness: RealVaultHarness
) -> None:
    """The one restriction the declaration cannot carry: the **stored** purpose.

    Both secrets are real rows created the same way, so the refusal cannot pass because the second
    secret is missing — only its purpose differs.
    """
    op = await harness.operator()
    sign_in = await harness.vault.store_installation_secret(
        op, "google", "sign_in_provider", api_key("client-secret")
    )
    smtp = await harness.vault.store_installation_secret(
        op, "smtp", "email_delivery", api_key("smtp-secret")
    )

    served = await listener.call("read_installation_secret", {"secret_id": sign_in})
    # The body carries the secret, so it is kept out of the failure diagnostics: the status is
    # asserted on its own, and the comparison is computed FIRST because pytest's assertion
    # introspection prints the operands of a comparison written inside an ``assert``, whatever
    # message is attached to it.
    assert served.status_code == 200
    served_the_stored_value = served.json()["fields"] == {"api_key": "client-secret"}
    assert served_the_stored_value, "the stored value was not served"

    refused = await listener.call("read_installation_secret", {"secret_id": smtp})
    assert refused.status_code == 403, refused.text
    assert _code(refused) == "vault.service_not_allowed"


async def test_a_foreign_service_identity_is_refused_on_every_declared_operation(
    listener: Listener, harness: RealVaultHarness
) -> None:
    """The caller-set negative control, on every declared operation rather than a convenient one.

    ``runner`` is a registered identity, so this measures the declared caller set and not an
    unknown token. A happy-path test cannot tell an enforced caller set from an ignored one; the
    refusal code is asserted by name because the adapter's is ``auth.forbidden``, not the vault's
    ``vault.service_not_allowed``.
    """
    op = await harness.operator()
    sign_in = await harness.vault.store_installation_secret(
        op, "google", "sign_in_provider", api_key("client-secret")
    )
    signup = await harness.sign_up()
    sealed = base64.b64encode(b"not-a-real-blob").decode()
    bodies: dict[str, dict[str, Any]] = {
        "create_tenant_key_for_signup": {"lifecycle_id": signup.lifecycle_id},
        "read_installation_secret": {"secret_id": sign_in},
        "seal_installation_value": {
            "purpose": "totp_seed",
            "context": "usr_1",
            "value": base64.b64encode(b"seed").decode(),
        },
        "open_installation_value": {
            "purpose": "totp_seed",
            "context": "usr_1",
            "sealed": sealed,
        },
    }
    # The broker's operation declares ``runner`` and nothing else, so for it ``auth`` is the
    # registered identity outside the set; the caller set is checked before anything else, so no
    # credential needs forwarding for the refusal to be the adapter's.
    bodies["credential_for_broker_provider"] = {"run_id": new_id("run"), "provider_id": "prv_1"}
    # Its connection twin (kernel v0.6.0, slice 2) declares ``runner`` alone too.
    bodies["credential_for_broker"] = {"connection_id": new_id("conn")}
    # M03 OQ 7's two (oaf-kernel#142, oaf-api#360), ``auth`` alone.
    bodies["installation_scan_version"] = {}
    bodies["report_sealed_values"] = {"counts": [], "scanned_version": 1}
    # The broker phase 2 pair (oaf-kernel#150): injection is ``runner``'s alone, so ``auth`` is
    # the foreign identity for it; the run-end revocation is ``orchestrator``'s alone, so
    # ``runner`` -- the broker, which holds a run credential too -- is the foreign one there.
    bodies["injection_for_run"] = {"connection_id": new_id("conn"), "on_remote_runner": False}
    bodies["revoke_minted_for_run"] = {"run_id": new_id("run")}
    # The box start's pair (oaf-kernel#185): ``runner``'s alone, so ``auth`` is foreign to them.
    bodies["mint_for_run"] = {"connection_id": new_id("conn")}
    bodies["revoke_minted"] = {"minted_ids": [new_id("mnt")]}
    # oaf-triggers' four (oaf-api#429): ``triggers`` alone, so ``runner`` is foreign to them.
    bodies.update(_trigger_bodies())
    # The watcher poll's read (oaf-kernel#224), ``triggers`` alone too.
    bodies["use_secret"] = {"secret_id": new_id("sec")}
    foreign = {name: OTHER_TOKEN for name in bodies}
    foreign["credential_for_broker_provider"] = AUTH_TOKEN
    foreign["credential_for_broker"] = AUTH_TOKEN
    foreign["injection_for_run"] = AUTH_TOKEN
    foreign["mint_for_run"] = AUTH_TOKEN
    foreign["revoke_minted"] = AUTH_TOKEN
    assert set(bodies) == {o.name for o in declared_operations(VaultInternalV1)}, (
        "cover every declared operation"
    )

    for name, body in bodies.items():
        response = await listener.call(name, body, token=foreign[name], key=uuid.uuid4().hex)
        assert response.status_code == 403, f"{name}: {response.text}"
        assert _code(response) == "auth.forbidden", name

    # The refusal is the caller set and not a broken request: the same bodies are served to auth.
    assert (
        await listener.call("read_installation_secret", bodies["read_installation_secret"])
    ).status_code == 200
    # And nothing the refused calls asked for happened.
    assert await harness.tenant_key_versions(signup.tenant_id) == []
    assert await _holders(harness) == []


async def test_a_totp_seed_round_trips_as_base64_and_a_moved_context_does_not_open(
    listener: Listener,
) -> None:
    """Base64 on the wire, and the context is part of the seal rather than a comparison.

    The seed is chosen to be invalid UTF-8, which is the case the base64 annotation exists for: a
    raw-bytes field would raise inside serialisation for this value and cross unharmed for a
    friendlier one, so a test using ``b"seed"`` would pass either way.
    """
    seed = bytes([0xFF, 0xFE, 0x00, 0x80])
    assert not _is_utf8(seed), "the seed must not be valid UTF-8 or this test proves less"

    sealed = await listener.call(
        "seal_installation_value",
        {"purpose": "totp_seed", "context": "usr_1", "value": base64.b64encode(seed).decode()},
    )
    assert sealed.status_code == 200, sealed.text
    blob = sealed.json()["sealed"]

    opened = await listener.call(
        "open_installation_value",
        {"purpose": "totp_seed", "context": "usr_1", "sealed": blob},
    )
    assert opened.status_code == 200, opened.text
    assert base64.b64decode(opened.json()["value"]) == seed

    moved = await listener.call(
        "open_installation_value",
        {"purpose": "totp_seed", "context": "usr_2", "sealed": blob},
    )
    assert moved.status_code == 400, moved.text
    assert _code(moved) == "vault.sealed_value_invalid"


def _is_utf8(raw: bytes) -> bool:
    try:
        raw.decode()
    except UnicodeDecodeError:
        return False
    return True


async def test_a_purpose_outside_the_declaration_never_reaches_the_vault(
    listener: Listener,
) -> None:
    """``email_link`` is M13's and stays in process (R23).

    The declared ``purpose`` is ``Literal["totp_seed"]``, so this is refused by the adapter's own
    validation before any handler runs — a 422, not a callee-side code. Asserted on both sealing
    operations because a narrowed type on one of a pair is the easy half to get right.
    """
    for name in ("seal_installation_value", "open_installation_value"):
        body: dict[str, Any] = {"purpose": "email_link", "context": "eml_1"}
        body["value" if name == "seal_installation_value" else "sealed"] = base64.b64encode(
            b"x"
        ).decode()
        response = await listener.call(name, body)
        assert response.status_code == 422, f"{name}: {response.text}"


async def test_a_retried_signup_call_creates_one_key_not_two(
    router_listener: Listener, harness: RealVaultHarness
) -> None:
    """Deduplication is a property of the HTTP adapter, so this is asserted over it.

    Three calls on one sign-up row: the first creates, a replay of the same idempotency key must
    return the **same** response without running again, and a fresh key on the same row must reach
    the callee and be told ``already_created`` by the single-use row (T16). The key count after all
    three is what makes "one key, not two" a measurement rather than an inference from a response.
    """
    signup = await harness.sign_up()
    body = {"lifecycle_id": signup.lifecycle_id}
    key = uuid.uuid4().hex

    first = await router_listener.call("create_tenant_key_for_signup", body, key=key)
    assert first.status_code == 200, first.text
    assert first.json()["outcome"] == "created"
    assert await harness.tenant_key_versions(signup.tenant_id) == [1]

    replay = await router_listener.call("create_tenant_key_for_signup", body, key=key)
    assert replay.status_code == 200, replay.text
    assert replay.json() == first.json(), (
        "a replayed idempotency key must return the first response"
    )
    assert await harness.tenant_key_versions(signup.tenant_id) == [1]

    again = await router_listener.call("create_tenant_key_for_signup", body, key=uuid.uuid4().hex)
    assert again.status_code == 200, again.text
    assert again.json()["outcome"] == "already_created"
    assert await harness.tenant_key_versions(signup.tenant_id) == [1]
    assert await harness.lifecycle_key_state(signup.lifecycle_id) == "key_created"


async def test_a_forwarded_credential_is_refused_on_these_installation_operations(
    listener: Listener, harness: RealVaultHarness
) -> None:
    """``kinds=None`` means these take no credential at all (ADR 0020 point 4).

    The code is the adapter's: M1's real resolver, reached with this unknown credential, would
    answer ``auth.unauthenticated`` instead, so a credential that was resolved rather than refused
    fails here too.
    """
    op = await harness.operator()
    sign_in = await harness.vault.store_installation_secret(
        op, "google", "sign_in_provider", api_key("client-secret")
    )
    response = await listener.call(
        "read_installation_secret",
        {"secret_id": sign_in},
        behalf=f"{_sha256('not-a-live-credential')};ten_0000000000000000000000000",
    )
    assert response.status_code == 403, response.text
    assert _code(response) == "auth.credential_kind_not_accepted"


# --- the process's own settings (oaf-api#281) ---------------------------------------------------

_SEED_BODY = {"purpose": "totp_seed", "context": "usr_1", "value": base64.b64encode(b"s").decode()}


async def _seal_once(app: FastAPI) -> httpx.Response:
    headers = {AUTHORIZATION: f"Service {AUTH_TOKEN}", SOURCE: "system"}
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://internal.test") as client:
        return await client.post(
            f"{BASE}/seal_installation_value", json=_SEED_BODY, headers=headers
        )


async def test_without_the_notify_login_sealing_is_unavailable_and_the_log_names_the_setting(
    harness: RealVaultHarness, caplog: pytest.LogCaptureFixture
) -> None:
    """The second half of oaf-api#281: the installation key is readable only by ``oaf_notify``.

    The same process with and without ``OAF_NOTIFY_PASSWORD_FILE``, on the same database and key
    volume: without it the seal answers ``vault.unavailable`` and the log names the setting; with
    it, the next test's round trip. Measured on one process each, so the difference is the setting.
    """
    await register_services(harness)
    caplog.set_level("WARNING", logger="oaf_api.app")
    app = create_internal_app(listener_settings(harness, notify=False))
    async with app.router.lifespan_context(app):
        refused = await _seal_once(app)
    assert refused.status_code == 503, refused.text
    assert _code(refused) == "vault.unavailable"
    assert any("OAF_NOTIFY_PASSWORD_FILE" in r.getMessage() for r in caplog.records), [
        r.getMessage() for r in caplog.records
    ]

    configured = create_internal_app(listener_settings(harness))
    async with configured.router.lifespan_context(configured):
        sealed = await _seal_once(configured)
    assert sealed.status_code == 200, sealed.text


async def test_with_no_vault_every_operation_answers_vault_unavailable_naming_the_settings(
    harness: RealVaultHarness, caplog: pytest.LogCaptureFixture
) -> None:
    """No master-key volume, no M3 service login and no notify login: the contract is still served,
    and every declared operation answers ``vault.unavailable`` -- a code each declares but
    ``revoke_minted_for_run``, which still cannot record a run end without a vault -- rather than a
    404 that reads like a wrong address. Nothing is written: the sign-up row keeps no key."""
    await register_services(harness)
    caplog.set_level("WARNING", logger="oaf_api.app")
    settings = Settings(
        env="dev", database_url=SecretStr(harness.install.url("oaf_app", harness.database))
    )
    app = create_internal_app(settings)
    signup = await harness.sign_up()
    bodies: dict[str, dict[str, Any]] = {
        "create_tenant_key_for_signup": {"lifecycle_id": signup.lifecycle_id},
        "read_installation_secret": {"secret_id": str(uuid.uuid4())},
        "seal_installation_value": _SEED_BODY,
        "open_installation_value": {
            "purpose": "totp_seed",
            "context": "usr_1",
            "sealed": base64.b64encode(b"x" * 40).decode(),
        },
    }
    # The broker's operation takes the run's own credential, so it is called as ``runner`` under
    # one: a live run credential of the signed-up tenant, with the M2 row the resolver reads.
    run_id = new_id("run")
    run_hash = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
    async with harness.rooted() as conn:
        await conn.execute(
            text(
                "INSERT INTO m02_tenancy.tenants (id, name, kind, default_language, state) "
                "VALUES (:t, 'signed-up', 'standard', 'en', 'active') ON CONFLICT (id) DO NOTHING"
            ),
            {"t": to_uuid(signup.tenant_id, "ten")},
        )
        await conn.execute(
            text(
                "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at) "
                "VALUES (:h, :t, 'run', :s, now() + interval '1 hour')"
            ),
            {"h": run_hash, "t": to_uuid(signup.tenant_id, "ten"), "s": to_uuid(run_id, "run")},
        )
    bodies["credential_for_broker_provider"] = {"run_id": run_id, "provider_id": "prv_1"}
    bodies["credential_for_broker"] = {"connection_id": new_id("conn")}
    bodies["installation_scan_version"] = {}
    bodies["report_sealed_values"] = {"counts": [], "scanned_version": 1}
    bodies["injection_for_run"] = {"connection_id": new_id("conn"), "on_remote_runner": False}
    bodies["revoke_minted_for_run"] = {"run_id": run_id}
    bodies["mint_for_run"] = {"connection_id": new_id("conn")}
    bodies["revoke_minted"] = {"minted_ids": [new_id("mnt")]}
    as_runner = {
        "credential_for_broker_provider": f"{run_hash};{signup.tenant_id}",
        "credential_for_broker": f"{run_hash};{signup.tenant_id}",
        "injection_for_run": f"{run_hash};{signup.tenant_id}",
        "mint_for_run": f"{run_hash};{signup.tenant_id}",
        "revoke_minted": f"{run_hash};{signup.tenant_id}",
    }
    as_orchestrator = {"revoke_minted_for_run": f"{run_hash};{signup.tenant_id}"}
    # The watcher poll's read (oaf-kernel#224): ``triggers`` under a poll's ``job`` credential.
    job_hash = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
    async with harness.rooted() as conn:
        await conn.execute(
            text(
                "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at) "
                "VALUES (:h, :t, 'job', :s, now() + interval '1 hour')"
            ),
            {"h": job_hash, "t": to_uuid(signup.tenant_id, "ten"), "s": uuid.uuid4()},
        )
    bodies["use_secret"] = {"secret_id": new_id("sec")}
    as_watcher = {"use_secret": f"{job_hash};{signup.tenant_id}"}
    # oaf-triggers' four (oaf-api#429): the three secret operations under a live session of the
    # tenant, the signature check with no credential at all.
    session_hash = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
    async with harness.rooted() as conn:
        await conn.execute(
            text(
                "INSERT INTO oaf.credentials (hash, tenant_id, kind, subject_id, expires_at) "
                "VALUES (:h, :t, 'session', :s, now() + interval '1 hour')"
            ),
            {"h": session_hash, "t": to_uuid(signup.tenant_id, "ten"), "s": uuid.uuid4()},
        )
    bodies.update(_trigger_bodies())
    as_triggers = {
        name: f"{session_hash};{signup.tenant_id}"
        for name in _trigger_bodies()
        if name != "verify_webhook_signature"
    }
    assert set(bodies) == {o.name for o in declared_operations(VaultInternalV1)}
    listener = Listener(harness, app)
    async with app.router.lifespan_context(app):
        for name, body in bodies.items():
            behalf = (
                as_runner.get(name)
                or as_orchestrator.get(name)
                or as_triggers.get(name)
                or as_watcher.get(name)
            )
            if name in as_orchestrator:
                token = ORCHESTRATOR_TOKEN
            elif name in _trigger_bodies() or name in as_watcher:
                token = TRIGGERS_TOKEN
            else:
                token = OTHER_TOKEN if behalf else AUTH_TOKEN
            response = await listener.call(
                name, body, key=uuid.uuid4().hex, token=token, behalf=behalf
            )
            assert response.status_code == 503, f"{name}: {response.text}"
            assert _code(response) == "vault.unavailable", name
    # One line names every missing setting, the notify login's included, so fixing the named ones
    # does not lead to a restart into a gap the log had not mentioned.
    no_vault = [
        r.getMessage() for r in caplog.records if "no vault in this process" in r.getMessage()
    ]
    assert len(no_vault) == 1, [r.getMessage() for r in caplog.records]
    for setting in (
        "OAF_MASTER_KEY_DIR",
        "OAF_VAULT_SERVICE_PASSWORD_FILE",
        "OAF_NOTIFY_PASSWORD_FILE",
    ):
        assert setting in no_vault[0], no_vault[0]
    assert await harness.tenant_key_versions(signup.tenant_id) == []


@pytest.fixture
async def keyless(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[RealVaultHarness]:
    """The harness on an install with **no master key**, as the listener starts on a first boot."""
    h = RealVaultHarness(install, fresh_db, tmp_path / "master-keys", master_key=False)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def test_a_listener_started_before_the_first_master_key_seals_once_it_exists(
    keyless: RealVaultHarness,
) -> None:
    """The deployed order: ``api-internal`` starts with the install, before ``createFirstAdmin``
    makes the master key in the **API** process, whose ``key_created`` reboots only its own vault.

    Without ``recheck_while_keyless`` this listener's vault would stay closed until a restart, and
    enrolment -- the very next setup step -- would answer ``vault.unavailable``. The first seal is
    refused (there is no key), the key is made by the real ``MasterKeys`` outside this process's
    app, and the next seal on the **same** running app succeeds.
    """
    await register_services(keyless)
    app = create_internal_app(listener_settings(keyless))
    async with app.router.lifespan_context(app):
        before = await _seal_once(app)
        assert (before.status_code, _code(before)) == (503, "vault.unavailable"), before.text
        await keyless.lifecycle.create_initial_master_key(await keyless.operator())
        after = await _seal_once(app)
        assert after.status_code == 200, after.text


async def test_a_listener_whose_active_key_is_missing_stays_closed_when_the_file_returns(
    harness: RealVaultHarness,
) -> None:
    """The control for the re-check: it reopens a vault that never saw a key, and **never** one
    that found its active key missing (ADR 0016 point 10: restore the key, then restart). The key
    file is moved away before the process starts and put back while it runs; the seal stays
    refused on the running app, and a restarted one serves."""
    await register_services(harness)
    active = harness.real.active_key_id
    assert active is not None
    key_file = next(p for p in harness.key_dir.iterdir() if active in p.name)
    aside = key_file.with_name(key_file.name + ".aside")
    key_file.rename(aside)
    app = create_internal_app(listener_settings(harness))
    async with app.router.lifespan_context(app):
        first = await _seal_once(app)
        aside.rename(key_file)
        again = await _seal_once(app)
    assert (first.status_code, _code(first)) == (503, "vault.unavailable"), first.text
    assert (again.status_code, _code(again)) == (503, "vault.unavailable"), again.text

    restarted = create_internal_app(listener_settings(harness))
    async with restarted.router.lifespan_context(restarted):
        served = await _seal_once(restarted)
    assert served.status_code == 200, served.text


# --- M03 OQ 7 over the listener: M1's scan version and report (oaf-api#360) --------------------


async def _holders(harness: RealVaultHarness) -> list[tuple[str, int, int]]:
    async with harness.rooted() as conn:
        rows = await conn.execute(
            text(
                "SELECT owner, key_version, count FROM m03_vault.installation_key_holders "
                "ORDER BY 1, 2"
            )
        )
        return [(r[0], r[1], r[2]) for r in rows]


async def test_the_scan_version_is_the_active_installation_key_version(
    listener: Listener, harness: RealVaultHarness
) -> None:
    """A number that follows the rotation: 1, then 2. Not a constant, and never key material."""
    first = await listener.call("installation_scan_version", {})
    assert (first.status_code, first.json()) == (200, {"version": 1}), first.text
    await harness.vault.rotate_installation_key(await harness.operator())
    second = await listener.call("installation_scan_version", {})
    assert (second.status_code, second.json()) == (200, {"version": 2}), second.text


async def test_auth_reports_for_m01_only_whatever_the_body_names(
    listener: Listener, harness: RealVaultHarness
) -> None:
    """The owner is never taken from the request. A body naming ``m13`` writes M1's row and leaves
    M13's report exactly as M13 left it, so ``oaf-auth`` cannot clear the other owner's hold."""
    await harness.vault.rotate_installation_key(await harness.operator())
    # M13 holds one link on version 1.
    await harness.real.report_sealed_values("m13", {1: 1}, scanned_version=2)
    response = await listener.call(
        "report_sealed_values",
        {"owner": "m13", "counts": [{"version": 1, "count": 0}], "scanned_version": 2},
        key=uuid.uuid4().hex,
    )
    assert response.status_code == 200, response.text
    assert await _holders(harness) == [("m01", 1, 0), ("m13", 1, 1)]
    refused = await refusal(
        harness.vault.destroy_retired_installation_key(await harness.operator(), 1)
    )
    assert refused.details == {"pending": {"m13": 1}}


async def test_a_report_the_vault_refuses_is_request_validation_and_writes_nothing(
    listener: Listener, harness: RealVaultHarness
) -> None:
    """The callee's own checks behind the wire model's: a version that does not exist and a scan
    version above the active one. Each answers the declared ``request.validation``."""
    for body in (
        {"counts": [{"version": 7, "count": 0}], "scanned_version": 1},
        {"counts": [], "scanned_version": 2},
    ):
        response = await listener.call("report_sealed_values", body, key=uuid.uuid4().hex)
        assert response.status_code == 400, response.text
        assert _code(response) == "request.validation", body
    # The wire model's own refusals, before the callee: a negative count, a bool, version 0, and
    # one version named twice -- which, as object keys, would have collapsed to the last count.
    for body in (
        {"counts": [{"version": 1, "count": -1}], "scanned_version": 1},
        {"counts": [{"version": 1, "count": True}], "scanned_version": 1},
        {"counts": [], "scanned_version": 0},
        {
            "counts": [{"version": 1, "count": 5}, {"version": 1, "count": 0}],
            "scanned_version": 1,
        },
    ):
        response = await listener.call("report_sealed_values", body, key=uuid.uuid4().hex)
        assert response.status_code == 422, (body, response.text)
    assert await _holders(harness) == []


async def test_a_forwarded_credential_is_refused_on_the_report(
    listener: Listener, harness: RealVaultHarness
) -> None:
    """Installation-scope, like the other ``oaf-auth`` operations: a call carrying a credential is
    the adapter's ``auth.credential_kind_not_accepted`` and reaches no handler."""
    behalf = f"{hashlib.sha256(b'x').hexdigest()};{new_id('ten')}"
    for name, body in (
        ("installation_scan_version", {}),
        ("report_sealed_values", {"counts": [], "scanned_version": 1}),
    ):
        response = await listener.call(name, body, key=uuid.uuid4().hex, behalf=behalf)
        assert response.status_code == 403, response.text
        assert _code(response) == "auth.credential_kind_not_accepted", name
    assert await _holders(harness) == []
