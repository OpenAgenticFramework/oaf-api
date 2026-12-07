# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``credential_for_broker_provider``: the broker's provider key, within the run's own scope.

Ruling R22, oaf-api#290. Three modules have to be real for this to mean anything, and here they
are: M3 reads the run's scope from the real M1 and the provider's secret handle from the real M4,
and the key it returns came out of the real vault through M4's real door. ``RealProvidersHarness``
is reused rather than rebuilt -- it already carries that triple -- with M3's new seam bound on top,
which is what ``create_app`` does in the product.

Red without ``use_run_credentials`` bound: every answer here is ``vault.unavailable``.
"""

import asyncio
import hashlib
import uuid
from collections.abc import AsyncIterator
from datetime import datetime
from pathlib import Path

import httpx2 as httpx
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import RunScope
from oaf_kernel.contracts.m04_providers import ProviderCreate
from oaf_kernel.contracts.m05_tools import ConnectionInfo
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.internal.identity import AUTHORIZATION, IDEMPOTENCY_KEY, ON_BEHALF_OF, SOURCE
from pydantic import SecretStr

from oaf_api.app import create_internal_app
from oaf_api.settings import Settings
from tests.dbsupport import Install
from tests.m04.harness import RealProvidersHarness

KEY = "sk-planted-broker-0123456789abcdef"


class _NoConnections:
    """M5's ``get_connection`` for a harness with no M5: there is no connection to find. The
    provider path never asks; ``tests/m03/test_broker_connection.py`` binds the real M5."""

    async def get_connection(self, ctx: TenantContext, connection_id: str) -> ConnectionInfo:
        raise ApiError("connection.not_found", status=404)


@pytest.fixture
async def broker(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[RealProvidersHarness]:
    """The M4 harness with M3's run-credential seam bound, as ``create_app`` binds it."""
    h = RealProvidersHarness(install, fresh_db, tmp_path / "master-keys")
    await h.start()
    h.vault.use_run_credentials(
        identity=h.m01.credentials, providers=h.service, connections=_NoConnections()
    )
    try:
        yield h
    finally:
        await h.close()


async def _code(step: object) -> str | None:
    try:
        await step  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


async def _provider(harness: RealProvidersHarness, name: str) -> str:
    """A real provider of tenant ``a`` with a real key in the vault, through M4's own door."""
    ctx = await harness.context("a", "session", "admin")
    created = await harness.service.create_provider(
        ctx, ProviderCreate(kind="openai", name=name, key=SecretStr(KEY))
    )
    return created.id


async def _run(harness: RealProvidersHarness, *, providers: frozenset[str]) -> tuple[str, object]:
    """A run of tenant ``a`` with ``providers`` in its recorded scope, and its own credential."""
    run_id = new_id("run")
    starter = await harness.context("a", "session", "admin")
    await harness.m01.credentials.record_run_scope(
        starter,
        run_id,
        RunScope(
            version_ref=f"agent:{new_id('agt')}:1",
            started_by=starter.actor.id,
            bound_connection_ids=frozenset(),
            providers=providers,
            child_refs=frozenset(),
        ),
    )
    value = await harness.m01.bearer("run", "a", subject=run_id)
    return run_id, await harness.m01.resolve_bearer(value)


async def test_credential_for_broker_provider_refuses_provider_outside_scope(
    broker: RealProvidersHarness,
) -> None:
    """A provider the run was not pinned to is refused, and the pinned one is served.

    Both halves, because either alone passes for the wrong reason: without the refusal the scope
    is not being read at all, and without the success the refusal could be M3 answering
    ``vault.provider_not_bound_to_run`` to everything -- which is what an empty ``providers`` set
    would produce if the scope read quietly returned nothing.
    """
    pinned = await _provider(broker, "pinned")
    unpinned = await _provider(broker, "unpinned")
    run_id, ctx = await _run(broker, providers=frozenset({pinned}))

    value = await broker.vault.credential_for_broker_provider(ctx, run_id, pinned)
    assert value.fields["api_key"].get_secret_value() == KEY

    assert await _code(broker.vault.credential_for_broker_provider(ctx, run_id, unpinned)) == (
        "vault.provider_not_bound_to_run"
    )
    # A provider id that names nothing of this tenant gets the same answer as one that exists and
    # is not pinned: the refusal turns on the run's scope, so it is no oracle over the providers.
    assert (
        await _code(broker.vault.credential_for_broker_provider(ctx, run_id, new_id("prv")))
        == "vault.provider_not_bound_to_run"
    )


async def test_credential_for_broker_provider_refuses_another_run_and_another_kind(
    broker: RealProvidersHarness,
) -> None:
    """``run_id`` must be the credential's own run (ruling R37), and the kind must be ``run``.

    The second run is pinned to the **same** provider, so what refuses the first run's credential
    is the run id and not the provider list -- the mistake a test with two differently pinned runs
    would not catch.
    """
    pinned = await _provider(broker, "pinned")
    mine, ctx = await _run(broker, providers=frozenset({pinned}))
    theirs, _ = await _run(broker, providers=frozenset({pinned}))
    assert (await broker.vault.credential_for_broker_provider(ctx, mine, pinned)).fields
    assert await _code(broker.vault.credential_for_broker_provider(ctx, theirs, pinned)) == (
        "auth.forbidden"
    )
    session = await broker.context("a", "session", "admin")
    assert await _code(broker.vault.credential_for_broker_provider(session, mine, pinned)) == (
        "auth.credential_kind_not_accepted"
    )


async def test_the_broker_read_is_audited_with_the_run_and_the_provider(
    broker: RealProvidersHarness,
) -> None:
    """Audited per run with the provider id (ruling R22), and the key is in no entry.

    The ``run`` field of the ordinary ``use_secret`` path is ``None``; without this a key read for
    a run would be indistinguishable in the stream from a module reading one for a person.
    """
    pinned = await _provider(broker, "pinned")
    run_id, ctx = await _run(broker, providers=frozenset({pinned}))
    # M4's own key test read the key once already, with no run: that entry is the control for the
    # one below, and comparing the whole log would hide which of the two carries the run.
    reads_before = await broker.secret_reads(ctx)
    assert [(r.service, r.run) for r in reads_before] == [("M4", None)]
    before = len(broker.vault_audit)
    await broker.vault.credential_for_broker_provider(ctx, run_id, pinned)
    used = [e for e in broker.vault_audit[before:] if e.action == "vault.secret.used"]
    assert len(used) == 1, [e.action for e in broker.vault_audit[before:]]
    assert used[0].after == {
        "service": "M4",
        "reason": f"broker route for {pinned}",
        "run": run_id,
        "provider": pinned,
    }
    assert KEY not in repr(broker.vault_audit)
    # And the read is in M3's own access log, under M4's identity and **this run**: the
    # ``run_id`` column has been in ``0001_vault`` from the start and nothing wrote it until now.
    reads = await broker.secret_reads(ctx)
    assert [(r.service, r.run) for r in reads[len(reads_before) :]] == [("M4", run_id)]


async def test_credential_for_broker_provider_answers_unavailable_when_unbound(
    install: Install, fresh_db: str, tmp_path: Path
) -> None:
    """A process that never bound the seam refuses rather than raising ``AttributeError``.

    The one state ``use_run_credentials`` exists to make answerable: ``build_vault`` runs before
    M4's service exists, so between the two the operation has no M1 and no M4 to call.
    """
    h = RealProvidersHarness(install, fresh_db, tmp_path / "master-keys")
    await h.start()
    try:
        run_id, ctx = await _run(h, providers=frozenset({await _provider(h, "pinned")}))
        assert (
            await _code(h.vault.credential_for_broker_provider(ctx, run_id, new_id("prv")))
            == "vault.unavailable"
        )
    finally:
        await h.close()


# --- the deployed internal listener: the whole path the slice's broker takes ---------------------
#
# ``create_internal_app`` itself, built from ``Settings`` as compose configures it, so a pass says
# the deployed process binds M3's run-credential seam and serves M1's and M4's operations -- not
# only that each ``mount`` would if somebody called it. Before the thin slice's wiring the factory
# left the seam unbound and mounted neither, so every step below past the first answered 404 or
# ``vault.unavailable``.

ORCHESTRATOR_TOKEN = "probe-orch-service-token-0123456789"
RUNNER_TOKEN = "probe-runner-service-token-0123456789"


class _Process:
    def __init__(self, app: object) -> None:
        self.app = app

    async def call(
        self,
        operation: str,
        body: dict[str, object],
        *,
        service: str,
        behalf: tuple[str, str] | None = None,
        mutating: bool = False,
    ) -> httpx.Response:
        token = ORCHESTRATOR_TOKEN if service == "orchestrator" else RUNNER_TOKEN
        headers = {AUTHORIZATION: f"Service {token}", SOURCE: "system"}
        if behalf is not None:
            headers[ON_BEHALF_OF] = f"{behalf[0]};{behalf[1]}"
        if mutating:
            headers[IDEMPOTENCY_KEY] = uuid.uuid4().hex
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app),  # type: ignore[arg-type]
            base_url="http://internal.test",
        ) as client:
            return await client.post(operation, json=body, headers=headers)


def _pair(ctx: TenantContext) -> tuple[str, str]:
    return ctx.credential_hash.get_secret_value(), ctx.tenant_id


def _error(response: httpx.Response) -> str:
    return str(response.json().get("error", {}).get("code", response.status_code))


@pytest.fixture
async def process(broker: RealProvidersHarness) -> AsyncIterator[_Process]:
    """The internal listener process over the harness's database and master-key volume, with the
    two service identities the slice's callers hold registered and the M2 row its resolver reads
    for tenant ``a`` planted (M2's service is not what this measures)."""
    for service, token in (("orchestrator", ORCHESTRATOR_TOKEN), ("runner", RUNNER_TOKEN)):
        broker.su.execute(
            "INSERT INTO oaf.service_identities (service, token_hash) VALUES (%s, %s)",
            (service, hashlib.sha256(token.encode()).hexdigest()),
        )
    broker.su.execute(
        "INSERT INTO m02_tenancy.tenants (id, name, kind, default_language, state) "
        "VALUES (%s, 'a', 'standard', 'en', 'active') ON CONFLICT (id) DO NOTHING",
        (to_uuid(broker.m01.tenant("a"), "ten"),),
    )
    secrets = broker.install.secrets_dir
    app = create_internal_app(
        Settings(
            env="dev",
            database_url=SecretStr(broker.install.url("oaf_app", broker.database)),
            master_key_dir=broker.key_dir,
            vault_service_password_file=secrets / "oaf_vault_service.password",
            notify_password_file=secrets / "oaf_notify.password",
        )
    )
    async with app.router.lifespan_context(app):
        yield _Process(app)


async def test_the_deployed_listener_serves_the_brokers_whole_path(
    broker: RealProvidersHarness, process: _Process
) -> None:
    """Run start, broker token, the broker's lookup, the route and the key, in the order the slice
    makes them, each through the deployed process under the identity and credential that makes it.

    The key is asserted for the pinned provider and refused for another of the same tenant, so the
    success cannot be a seam that answers every provider.
    """
    pinned = await _provider(broker, "pinned")
    unpinned = await _provider(broker, "unpinned")
    starter = await broker.context("a", "session", "admin")

    # oaf-orchestrator, at startRun, under the session that started the run.
    allowed = await process.call(
        "/internal/m01/v1/authorize",
        {"action": "agent.run"},
        service="orchestrator",
        behalf=_pair(starter),
    )
    assert allowed.status_code == 200, allowed.text
    run_id = new_id("run")
    recorded = await process.call(
        "/internal/m01/v1/record_run_scope",
        {
            "run_id": run_id,
            "scope": {
                "version_ref": f"agent:{new_id('agt')}:1",
                "started_by": starter.actor.id,
                "bound_connection_ids": [],
                "providers": [pinned],
                "child_refs": [],
            },
        },
        service="orchestrator",
        behalf=_pair(starter),
        mutating=True,
    )
    assert recorded.status_code == 200, recorded.text
    # The claim mints the run credential (A13, M9's definer); seeded here.
    run = await broker.m01.resolve_bearer(await broker.m01.bearer("run", "a", subject=run_id))

    # oaf-runner, at start_box, under the run credential.
    issued = await process.call(
        "/internal/m01/v1/issue_broker_token",
        {"run_id": run_id},
        service="runner",
        behalf=_pair(run),
        mutating=True,
    )
    assert issued.status_code == 200, issued.text
    token = issued.json()["token"]
    box = {"box_address": "10.4.0.7"}
    bound = await process.call(
        "/internal/m01/v1/bind_broker_token",
        {"run_id": run_id, "binding": box},
        service="runner",
        behalf=_pair(run),
        mutating=True,
    )
    assert bound.status_code == 200, bound.text

    # The broker: the token's lookup with no credential, then everything under the grant's.
    resolved = await process.call(
        "/internal/m01/v1/resolve_broker_token",
        {"token_hash": hashlib.sha256(token.encode()).hexdigest(), "source": box},
        service="runner",
    )
    assert resolved.status_code == 200, resolved.text
    grant = resolved.json()
    forwarded = (grant["run_credential_hash"], grant["tenant_id"])
    assert forwarded == _pair(run)
    # The token's own expiry (oaf-runner#4, oaf-kernel#150), which the broker caps its grant cache
    # at: the row's value, read back from the token's own row, not merely some time.
    stored_expiry = broker.su.execute(
        "SELECT expires_at FROM oaf.broker_tokens WHERE hash = %s",
        (hashlib.sha256(token.encode()).hexdigest(),),
    ).fetchone()
    assert stored_expiry is not None
    assert datetime.fromisoformat(grant["expires_at"]) == stored_expiry[0]

    live = await process.call(
        "/internal/m01/v1/is_credential_live", {}, service="runner", behalf=forwarded
    )
    assert (live.status_code, live.json()) == (200, {"live": True})

    route = await process.call(
        "/internal/m04/v1/get_provider_route",
        {"provider_id": pinned},
        service="runner",
        behalf=forwarded,
    )
    assert route.status_code == 200, route.text
    assert route.json()["provider_id"] == pinned
    assert route.json()["protocol"] == "openai_chat"
    assert KEY not in route.text, "a route carries no key (R22)"

    key = await process.call(
        "/internal/m03/v1/credential_for_broker_provider",
        {"run_id": run_id, "provider_id": pinned},
        service="runner",
        behalf=forwarded,
    )
    # Computed before the assert: pytest prints a comparison's operands, and one is the key.
    assert key.status_code == 200, _error(key)
    served_the_key = key.json()["fields"] == {"api_key": KEY}
    assert served_the_key, "the pinned provider's key, to the broker"

    other = await process.call(
        "/internal/m03/v1/credential_for_broker_provider",
        {"run_id": run_id, "provider_id": unpinned},
        service="runner",
        behalf=forwarded,
    )
    assert _error(other) == "vault.provider_not_bound_to_run"

    # The broker's usage of record for that call, under the grant's credential (P2-G24).
    usage = await process.call(
        "/internal/m04/v1/record_usage",
        _usage_body(run_id, pinned, grant["version_ref"]),
        service="runner",
        behalf=forwarded,
        mutating=True,
    )
    assert usage.status_code == 200, usage.text
    assert (usage.json()["run_id"], usage.json()["source"]) == (run_id, "broker")

    # oaf-orchestrator, at run end: what was minted for the run (nothing, in phase 2).
    minted = await process.call(
        "/internal/m03/v1/revoke_minted_for_run",
        {"run_id": run_id},
        service="orchestrator",
        behalf=_pair(run),
        mutating=True,
    )
    assert minted.status_code == 200, minted.text

    # oaf-orchestrator, at run end: the broker token goes first, and the lookup then fails.
    revoked = await process.call(
        "/internal/m01/v1/revoke_broker_tokens",
        {"run_id": run_id},
        service="orchestrator",
        behalf=_pair(run),
        mutating=True,
    )
    assert revoked.status_code == 200, revoked.text
    after = await process.call(
        "/internal/m01/v1/resolve_broker_token",
        {"token_hash": hashlib.sha256(token.encode()).hexdigest(), "source": box},
        service="runner",
    )
    assert _error(after) == "auth.broker_token_invalid"


# ---------------------------------------------------------------- the usage of record
#
# ``record_usage`` over the listener (P2-G24; oaf-runner#4, oaf-kernel#150): ``runner`` alone,
# under a run credential alone, idempotent per ``call_id``, for the forwarded run and its tenant
# only.


def _usage_body(
    run_id: str, provider_id: str, version_ref: str, **over: object
) -> dict[str, object]:
    body: dict[str, object] = {
        "call_id": uuid.uuid4().hex,
        "run_id": run_id,
        "version_ref": version_ref,
        "provider_id": provider_id,
        "requested_model": "gpt-4o",
        "answered_model": "gpt-4o-2024-08-06",
        "input_tokens": 120,
        "output_tokens": 30,
        "cached_tokens": 0,
        "latency_ms": 840,
        "status": "ok",
    }
    body.update(over)
    return body


def _usage_rows(harness: RealProvidersHarness) -> list[tuple[str, str, str]]:
    """Every broker usage row in the database, all tenants: (tenant, run, call id)."""
    rows = harness.su.execute(
        "SELECT tenant_id::text, run_id::text, call_id FROM m04_providers.usage_records "
        "WHERE source = 'broker' ORDER BY at, call_id"
    ).fetchall()
    return [(t, r, c) for t, r, c in rows]


async def _started(
    harness: RealProvidersHarness, tenant: str, providers: frozenset[str]
) -> tuple[str, TenantContext, str]:
    """A run of ``tenant`` with ``providers`` in its scope: its id, credential and version."""
    run_id = new_id("run")
    version = f"agent:{new_id('agt')}:1"
    starter = await harness.context(tenant, "session", "admin")
    await harness.m01.credentials.record_run_scope(
        starter,
        run_id,
        RunScope(
            version_ref=version,
            started_by=starter.actor.id,
            bound_connection_ids=frozenset(),
            providers=providers,
            child_refs=frozenset(),
        ),
    )
    ctx = await harness.m01.resolve_bearer(await harness.m01.bearer("run", tenant, subject=run_id))
    return run_id, ctx, version


async def test_record_usage_over_the_listener_is_idempotent_and_the_runs_own(
    broker: RealProvidersHarness, process: _Process
) -> None:
    """One call recorded once however often it is retried; a record naming another run of the
    same tenant, or replaying another run's call id, is ``auth.forbidden`` and writes and returns
    nothing; the caller set and the credential kind are the declaration's.

    Two runs of one tenant, each recording for itself in the same test, so what refuses is the
    pairing of credential and body and not something about either run.
    """
    provider = await _provider(broker, "pinned")
    run_one, ctx_one, version_one = await _started(broker, "a", frozenset({provider}))
    run_two, ctx_two, version_two = await _started(broker, "a", frozenset({provider}))
    path = "/internal/m04/v1/record_usage"

    body = _usage_body(run_one, provider, version_one)
    first = await process.call(path, body, service="runner", behalf=_pair(ctx_one), mutating=True)
    assert first.status_code == 200, first.text
    # A retry by the broker: a new idempotency key, the same call id. Stored once.
    again = await process.call(path, body, service="runner", behalf=_pair(ctx_one), mutating=True)
    assert again.status_code == 200, again.text
    assert again.json() == first.json()
    own = await process.call(
        path,
        _usage_body(run_two, provider, version_two),
        service="runner",
        behalf=_pair(ctx_two),
        mutating=True,
    )
    assert own.status_code == 200, own.text
    rows = _usage_rows(broker)
    assert len(rows) == 2, rows

    # Run one's credential, run two's id in the body.
    forged = await process.call(
        path,
        _usage_body(run_two, provider, version_two),
        service="runner",
        behalf=_pair(ctx_one),
        mutating=True,
    )
    assert (forged.status_code, _error(forged)) == (403, "auth.forbidden")
    # Run two's credential replaying run one's call id with its own run id: the stored row is run
    # one's, so it is neither overwritten nor handed back.
    replay = await process.call(
        path,
        {**body, "run_id": run_two, "version_ref": version_two},
        service="runner",
        behalf=_pair(ctx_two),
        mutating=True,
    )
    assert (replay.status_code, _error(replay)) == (403, "auth.forbidden")
    assert first.json()["id"] not in replay.text
    assert _usage_rows(broker) == rows

    # The caller set is ``runner``; the credential kind is ``run``.
    foreign = await process.call(
        path,
        _usage_body(run_one, provider, version_one),
        service="orchestrator",
        behalf=_pair(ctx_one),
        mutating=True,
    )
    assert (foreign.status_code, _error(foreign)) == (403, "auth.forbidden")
    admin = await broker.context("a", "session", "admin")
    as_admin = await process.call(
        path,
        _usage_body(run_one, provider, version_one),
        service="runner",
        behalf=_pair(admin),
        mutating=True,
    )
    assert (as_admin.status_code, _error(as_admin)) == (403, "auth.credential_kind_not_accepted")
    assert _usage_rows(broker) == rows


async def _assistant_started(
    harness: RealProvidersHarness, tenant: str, providers: frozenset[str]
) -> tuple[str, TenantContext, str]:
    """The meta assistant's run of ``tenant`` on behalf of its starter (R12): its credential
    resolves to actor *the user*, while the run the database derives from it is still the run."""
    run_id = new_id("run")
    version = "assistant:assistant:1"
    user = await harness.context(tenant, "session", "builder")
    await harness.m01.credentials.record_run_scope(
        user,
        run_id,
        RunScope(
            version_ref=version,
            started_by=user.actor.id,
            bound_connection_ids=frozenset(),
            providers=providers,
            child_refs=frozenset(),
            on_behalf_of_user_id=user.actor.id,
            allowed_operations=frozenset({"listAgents"}),
        ),
    )
    ctx = await harness.m01.resolve_bearer(await harness.m01.bearer("run", tenant, subject=run_id))
    assert (ctx.actor.kind, ctx.actor.id, ctx.source) == ("user", user.actor.id, "assistant")
    return run_id, ctx, version


async def test_record_usage_over_the_listener_admits_the_assistants_run_for_its_own_run_only(
    broker: RealProvidersHarness, process: _Process
) -> None:
    """oaf-api#562: the meta assistant's run acts for its user, so its context's actor is that
    user and not the run. Its broker still records its own usage (the run the database derives
    from the credential), and still records nothing for another run of the tenant: not under
    another run's id, and not by replaying another run's call id."""
    provider = await _provider(broker, "pinned")
    run_a, ctx_a, version_a = await _assistant_started(broker, "a", frozenset({provider}))
    run_o, ctx_o, version_o = await _started(broker, "a", frozenset({provider}))
    path = "/internal/m04/v1/record_usage"

    body = _usage_body(run_a, provider, version_a)
    own = await process.call(path, body, service="runner", behalf=_pair(ctx_a), mutating=True)
    assert own.status_code == 200, own.text
    assert own.json()["run_id"] == run_a
    other = _usage_body(run_o, provider, version_o)
    theirs = await process.call(path, other, service="runner", behalf=_pair(ctx_o), mutating=True)
    assert theirs.status_code == 200, theirs.text
    rows = _usage_rows(broker)
    assert len(rows) == 2, rows

    # The assistant's credential naming the other run in the body.
    forged = await process.call(
        path,
        _usage_body(run_o, provider, version_a),
        service="runner",
        behalf=_pair(ctx_a),
        mutating=True,
    )
    assert (forged.status_code, _error(forged)) == (403, "auth.forbidden")
    # Replaying the other run's call id under its own run id: neither overwritten nor returned.
    replay = await process.call(
        path,
        {**other, "run_id": run_a, "version_ref": version_a},
        service="runner",
        behalf=_pair(ctx_a),
        mutating=True,
    )
    assert (replay.status_code, _error(replay)) == (403, "auth.forbidden")
    assert theirs.json()["id"] not in replay.text
    assert _usage_rows(broker) == rows


async def test_record_usage_own_run_only_is_decided_in_the_write_and_fails_closed(
    broker: RealProvidersHarness,
) -> None:
    """oaf-api#562: the listener's check lives in ``record_usage``'s own transaction
    (``own_run_only``), against the run the database derives from the credential. Another run's
    id writes nothing; replaying another run's call id returns nothing; every credential kind that
    is not a run is refused before anything is written. The control is the run's own record."""
    from oaf_kernel.contracts.m04_providers import UsageRecordIn

    svc = broker.service
    provider = await _provider(broker, "pinned")
    run_a, ctx_a, version_a = await _assistant_started(broker, "a", frozenset({provider}))
    run_o, ctx_o, version_o = await _started(broker, "a", frozenset({provider}))

    def record(run_id: str, version: str, **over: object) -> UsageRecordIn:
        return UsageRecordIn.model_validate(_usage_body(run_id, provider, version, **over))

    mine = await svc.record_usage(ctx_a, record(run_a, version_a), own_run_only=True)
    assert mine.run_id == run_a
    theirs_in = record(run_o, version_o)
    theirs = await svc.record_usage(ctx_o, theirs_in, own_run_only=True)
    rows = _usage_rows(broker)
    assert len(rows) == 2, rows

    assert await _code(svc.record_usage(ctx_a, record(run_o, version_a), own_run_only=True)) == (
        "auth.forbidden"
    )
    replay = record(run_a, version_a, call_id=theirs_in.call_id)
    assert await _code(svc.record_usage(ctx_a, replay, own_run_only=True)) == "auth.forbidden"
    for kind in ("session", "api_key", "delegation", "job"):
        other = await broker.context("a", kind, "admin" if kind in ("session", "api_key") else None)
        code = await _code(svc.record_usage(other, record(run_a, version_a), own_run_only=True))
        assert code is not None and code.startswith("auth."), (kind, code)
    assert _usage_rows(broker) == rows
    assert theirs.id != mine.id


async def test_record_usage_over_the_listener_never_records_for_another_workspace(
    broker: RealProvidersHarness, process: _Process
) -> None:
    """A run of tenant ``b`` naming tenant ``a``'s provider is ``provider.not_found``: the tenant
    is the forwarded credential's, so the provider is looked up behind ``b``'s wall and nothing
    lands in either tenant. The control is the same body recorded by a run of ``a``."""
    broker.su.execute(
        "INSERT INTO m02_tenancy.tenants (id, name, kind, default_language, state) "
        "VALUES (%s, 'b', 'standard', 'en', 'active') ON CONFLICT (id) DO NOTHING",
        (to_uuid(broker.m01.tenant("b"), "ten"),),
    )
    provider = await _provider(broker, "pinned")
    run_a, ctx_a, version_a = await _started(broker, "a", frozenset({provider}))
    run_b, ctx_b, version_b = await _started(broker, "b", frozenset({provider}))
    path = "/internal/m04/v1/record_usage"

    ok = await process.call(
        path,
        _usage_body(run_a, provider, version_a),
        service="runner",
        behalf=_pair(ctx_a),
        mutating=True,
    )
    assert ok.status_code == 200, ok.text
    rows = _usage_rows(broker)
    assert [t for t, _, _ in rows] == [str(to_uuid(ctx_a.tenant_id, "ten"))]

    refused = await process.call(
        path,
        _usage_body(run_b, provider, version_b),
        service="runner",
        behalf=_pair(ctx_b),
        mutating=True,
    )
    assert (refused.status_code, _error(refused)) == (404, "provider.not_found")
    assert _usage_rows(broker) == rows


async def test_record_usage_retried_concurrently_is_stored_once(
    broker: RealProvidersHarness, process: _Process
) -> None:
    """The broker's retry can overlap the first attempt: two requests for one ``call_id`` in
    flight at once, each under its own idempotency key, so the adapter's deduplication does not
    collapse them and only the ``(tenant_id, call_id)`` conflict can. Both answer the one stored
    record, and exactly one row exists. Repeated, so a lucky serial interleaving is not the only
    one measured."""
    provider = await _provider(broker, "pinned")
    run_id, ctx, version = await _started(broker, "a", frozenset({provider}))
    path = "/internal/m04/v1/record_usage"
    for _ in range(5):
        body = _usage_body(run_id, provider, version)
        answers = await asyncio.gather(
            *(
                process.call(path, body, service="runner", behalf=_pair(ctx), mutating=True)
                for _ in range(2)
            )
        )
        assert [a.status_code for a in answers] == [200, 200], [a.text for a in answers]
        assert answers[0].json()["id"] == answers[1].json()["id"]
        stored = [c for _, _, c in _usage_rows(broker) if c == body["call_id"]]
        assert stored == [body["call_id"]], stored
