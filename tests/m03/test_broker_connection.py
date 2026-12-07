# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``credential_for_broker``: a connection's secret for the broker, for the run's own bound
connections only (S10-3; slice 2, oaf-api#308).

Four modules are real here, because each refusal belongs to a different one: M3 reads the run's
scope from the real M1 and the connection's vault handle from the real M5 (which re-checks
``connection.use`` with the real M1 and reads behind the real tenant wall), and the token it
returns came out of the real vault, where M5 stored it through ``create_secret``.
``RealConnectionsHarness`` already carries that set; M3's seam is bound on top, as ``create_app``
and ``create_internal_app`` bind it.

Every refusal is paired with the same call admitted, so a door that refused everybody could not
pass. Red without the seam bound: every answer is ``vault.unavailable``.
"""

import hashlib
import logging
import uuid
from collections.abc import AsyncIterator
from pathlib import Path

import httpx2 as httpx
import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import ConnectionInfo
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.internal.identity import AUTHORIZATION, IDEMPOTENCY_KEY, ON_BEHALF_OF, SOURCE

from oaf_api.app import create_internal_app
from tests.dbsupport import Install
from tests.m05.allowlist import leaked
from tests.m05.harness import RealConnectionsHarness

TOKEN = "ghp_plantedS13BrokerToken0123456789abcdefXYZ"
OTHER_TOKEN = "ghp_plantedS13OtherToken0123456789abcdefUVW"
REPOSITORY = "acme/website"


class _NoProviders:
    """M4's handle read for a harness with no M4: the connection path never asks."""

    async def get_provider_secret_handle(self, ctx: TenantContext, provider_id: str) -> None:
        return None


@pytest.fixture
async def harness(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[RealConnectionsHarness]:
    """The M5 harness with M3's run-credential seam bound to the real M1 and the real M5."""
    h = RealConnectionsHarness(install, fresh_db, tmp_path / "master-keys")
    await h.start()
    h.vault.use_run_credentials(
        identity=h.m01.credentials, providers=_NoProviders(), connections=h.connections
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


def _token(value: object) -> str:
    return value.fields["token"].get_secret_value()  # type: ignore[attr-defined]


def _reads(h: RealConnectionsHarness, tenant_id: str) -> list[tuple[str, str | None, str]]:
    """M3's ``secret_access_log`` for one tenant, oldest first: (service, run, reason)."""
    rows = h.su.execute(
        "SELECT service_identity, run_id, reason FROM m03_vault.secret_access_log "
        "WHERE tenant_id = %s ORDER BY at, id",
        (to_uuid(tenant_id, "ten"),),
    ).fetchall()
    return [(s, None if r is None else from_uuid(r, "run"), reason) for s, r, reason in rows]


# ---------------------------------------------------------------- the scope


async def test_credential_for_broker_refuses_connection_outside_scope(
    harness: RealConnectionsHarness,
) -> None:
    """A connection the run is not bound to is ``vault.not_bound_to_run``; the bound one is
    served.

    Both halves, because either alone passes for the wrong reason: without the refusal the scope
    is not being read, and without the success the refusal could be the vault answering
    ``not_bound_to_run`` to everything -- which an empty scope read would produce. The unbound
    connection is real, of the same tenant and the same creator, so the only difference between
    the two calls is the run's scope.
    """
    builder = await harness.context("t1", "session", "builder")
    bound = await harness.create_github_connection(builder, REPOSITORY, TOKEN)
    unbound = await harness.create_github_connection(builder, REPOSITORY, OTHER_TOKEN)
    run = await harness.run_context("t1", [bound])

    served = await harness.vault.credential_for_broker(run, bound)
    assert _token(served) == TOKEN, "the bound connection's own token"

    assert await _code(harness.vault.credential_for_broker(run, unbound)) == (
        "vault.not_bound_to_run"
    )
    # A connection id that names nothing gets the same answer as one that exists and is unbound:
    # the refusal turns on the run's scope before M5 is asked, so it is no oracle.
    assert await _code(harness.vault.credential_for_broker(run, new_id("conn"))) == (
        "vault.not_bound_to_run"
    )


async def test_broker_lookup_only_for_bound_connection(harness: RealConnectionsHarness) -> None:
    """The M03 phase 2 suite name: two runs of one tenant, each bound to its own connection, and
    each is served its own token and refused the other's.

    Two runs rather than one, so what refuses is the scope of **this** run and not a property of
    the connection: each connection is served to the run bound to it in the same test.
    """
    builder = await harness.context("t1", "session", "builder")
    first = await harness.create_github_connection(builder, REPOSITORY, TOKEN)
    second = await harness.create_github_connection(builder, REPOSITORY, OTHER_TOKEN)
    run_one = await harness.run_context("t1", [first])
    run_two = await harness.run_context("t1", [second])

    assert _token(await harness.vault.credential_for_broker(run_one, first)) == TOKEN
    assert _token(await harness.vault.credential_for_broker(run_two, second)) == OTHER_TOKEN
    assert await _code(harness.vault.credential_for_broker(run_one, second)) == (
        "vault.not_bound_to_run"
    )
    assert await _code(harness.vault.credential_for_broker(run_two, first)) == (
        "vault.not_bound_to_run"
    )


async def test_credential_for_broker_refuses_another_workspace(
    harness: RealConnectionsHarness,
) -> None:
    """Another tenant's connection is never served, **even when the run's scope names it**.

    The second case is the one that matters. A recorded scope is the orchestrator's word; if one
    ever named a connection id of another tenant, the scope check alone would admit it. What
    refuses it then is M5's read behind the tenant wall, under the run's own credential, so the
    vault answers ``vault.secret_not_found`` and reads nothing. The control is the same connection
    served to a run of its own tenant.
    """
    owner = await harness.context("t1", "session", "builder")
    theirs = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
    own_run = await harness.run_context("t1", [theirs])
    assert _token(await harness.vault.credential_for_broker(own_run, theirs)) == TOKEN
    reads_before = _reads(harness, owner.tenant_id)

    unscoped = await harness.run_context("t2", [])
    assert await _code(harness.vault.credential_for_broker(unscoped, theirs)) == (
        "vault.not_bound_to_run"
    )
    planted = await harness.run_context("t2", [theirs])
    assert await _code(harness.vault.credential_for_broker(planted, theirs)) == (
        "vault.secret_not_found"
    )
    # Nothing was read for either refusal, in either tenant's log.
    assert _reads(harness, owner.tenant_id) == reads_before
    assert _reads(harness, planted.tenant_id) == []


async def test_credential_for_broker_refuses_every_credential_but_a_run(
    harness: RealConnectionsHarness,
) -> None:
    """Only a run's own credential reaches the door; a session or key of an admin of the same
    tenant -- who could use the connection outside a run -- is refused before any scope is read.
    """
    admin = await harness.context("t1", "session", "admin")
    connection = await harness.create_github_connection(admin, REPOSITORY, TOKEN)
    run = await harness.run_context("t1", [connection])
    assert _token(await harness.vault.credential_for_broker(run, connection)) == TOKEN

    key = await harness.context("t1", "api_key", "admin")
    for ctx in (admin, key):
        assert await _code(harness.vault.credential_for_broker(ctx, connection)) == (
            "auth.credential_kind_not_accepted"
        ), ctx.credential


async def test_credential_for_broker_refuses_after_run_end(
    harness: RealConnectionsHarness,
) -> None:
    """At run end the orchestrator revokes the run's credential (``revoke_run_credential``); from
    then on the door is shut, and nothing more is read.

    The same run, the same bound connection, served immediately before: what changed is only that
    the run ended.
    """
    builder = await harness.context("t1", "session", "builder")
    connection = await harness.create_github_connection(builder, REPOSITORY, TOKEN)
    run = await harness.run_context("t1", [connection])
    assert _token(await harness.vault.credential_for_broker(run, connection)) == TOKEN
    reads_before = _reads(harness, run.tenant_id)
    audit_before = len(harness.vault_audit)

    await harness.m01.credentials.revoke_run_credential(run)

    assert await _code(harness.vault.credential_for_broker(run, connection)) == (
        "auth.unauthenticated"
    )
    assert _reads(harness, run.tenant_id) == reads_before
    assert len(harness.vault_audit) == audit_before


class _RevokingConnections:
    """M5's ``get_connection``, revoking the run's credential just after it answers: a run that
    ends after the scope check and before the secret is read."""

    def __init__(self, h: RealConnectionsHarness) -> None:
        self.h = h

    async def get_connection(self, ctx: TenantContext, connection_id: str) -> ConnectionInfo:
        info = await self.h.connections.get_connection(ctx, connection_id)
        await self.h.m01.credentials.revoke_run_credential(ctx)
        return info


async def test_credential_for_broker_refuses_a_run_that_ends_mid_request(
    harness: RealConnectionsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A revocation between the scope check and the read, and one during the read itself, each
    release nothing.

    The first is refused by the read's own scoped transaction. The second is the race: the read
    began under a live credential and the revocation committed before the value was returned, so
    only the re-check after the read refuses it -- the value is dropped in the vault. The control
    for both is the same run served before either revocation is injected.
    """
    builder = await harness.context("t1", "session", "builder")
    connection = await harness.create_github_connection(builder, REPOSITORY, TOKEN)

    # Between the scope check and the read.
    run = await harness.run_context("t1", [connection])
    assert _token(await harness.vault.credential_for_broker(run, connection)) == TOKEN
    harness.vault.use_run_credentials(
        identity=harness.m01.credentials,
        providers=_NoProviders(),
        connections=_RevokingConnections(harness),
    )
    assert await _code(harness.vault.credential_for_broker(run, connection)) == (
        "auth.unauthenticated"
    )
    harness.vault.use_run_credentials(
        identity=harness.m01.credentials, providers=_NoProviders(), connections=harness.connections
    )

    # During the read: the value is already decrypted when the run ends.
    run = await harness.run_context("t1", [connection])
    assert _token(await harness.vault.credential_for_broker(run, connection)) == TOKEN
    read = harness.vault._use_secret
    released: list[object] = []

    async def read_then_end(*args: object, **kwargs: object) -> object:
        value = await read(*args, **kwargs)  # type: ignore[arg-type]
        released.append(value)
        await harness.m01.credentials.revoke_run_credential(run)
        return value

    monkeypatch.setattr(harness.vault, "_use_secret", read_then_end)
    assert await _code(harness.vault.credential_for_broker(run, connection)) == (
        "auth.unauthenticated"
    )
    assert len(released) == 1, "the read did happen; only the re-check refused it"


async def test_credential_for_broker_answers_unavailable_when_unbound(
    install: Install, fresh_db: str, tmp_path: Path
) -> None:
    """A process that never bound the seam refuses rather than raising ``AttributeError`` -- and
    serves nothing, for a connection that is bound and real."""
    h = RealConnectionsHarness(install, fresh_db, tmp_path / "master-keys")
    await h.start()
    try:
        builder = await h.context("t1", "session", "builder")
        connection = await h.create_github_connection(builder, REPOSITORY, TOKEN)
        run = await h.run_context("t1", [connection])
        assert await _code(h.vault.credential_for_broker(run, connection)) == ("vault.unavailable")
    finally:
        await h.close()


# ---------------------------------------------------------------- the audit


async def test_the_broker_connection_read_is_audited_with_the_run_and_never_the_value(
    harness: RealConnectionsHarness,
) -> None:
    """``vault.secret.used`` with reason ``broker``, the run and the connection, and no value in
    any form; and M3's access log carries the read under the broker's label and this run.

    The control is the one read before it with no run (M5's own out-of-run read through its
    module door), so the run column is shown to be written by this path and not by every read.
    """
    builder = await harness.context("t1", "session", "builder")
    connection = await harness.create_github_connection(builder, REPOSITORY, TOKEN)
    info = await harness.connections.get_connection(builder, connection)
    assert await harness.vault_value(builder, info) == TOKEN
    run = await harness.run_context("t1", [connection])
    assert _reads(harness, run.tenant_id) == [("M5", None, "connection_test")]

    before = len(harness.vault_audit)
    await harness.vault.credential_for_broker(run, connection)
    used = [e for e in harness.vault_audit[before:] if e.action == "vault.secret.used"]
    assert len(used) == 1, [e.action for e in harness.vault_audit[before:]]
    assert used[0].after == {
        "service": "M10",
        "reason": "broker",
        "run": run.actor.id,
        "connection": connection,
    }
    assert used[0].target_id == info.secret_id
    entries = [e.model_dump_json() for e in harness.vault_audit] + [
        repr(e) for e in harness.vault_audit
    ]
    assert leaked(TOKEN, entries) == []
    assert _reads(harness, run.tenant_id)[1:] == [("M10", run.actor.id, "broker")]


# ---------------------------------------------------------------- the deployed listener
#
# ``create_internal_app`` itself, built from ``Settings`` as compose configures it, over the
# harness's database and master-key volume: a pass says the deployed process binds M3's seam to
# M5 and serves the operation under the declared caller set -- not only that the vault would if
# somebody called it.

RUNNER_TOKEN = "probe-runner-service-token-s13-0123456789"
ORCHESTRATOR_TOKEN = "probe-orch-service-token-s13-0123456789"
AUTH_TOKEN = "probe-auth-service-token-s13-0123456789"
_TOKENS = {"runner": RUNNER_TOKEN, "orchestrator": ORCHESTRATOR_TOKEN, "auth": AUTH_TOKEN}


class _Process:
    def __init__(self, app: object) -> None:
        self.app = app

    async def call(
        self,
        operation: str,
        body: dict[str, object],
        *,
        service: str,
        behalf: tuple[str, str] | None,
        mutating: bool = False,
    ) -> httpx.Response:
        headers = {AUTHORIZATION: f"Service {_TOKENS[service]}", SOURCE: "system"}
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
async def process(harness: RealConnectionsHarness) -> AsyncIterator[_Process]:
    """The internal listener process, with the three service identities registered and the M2
    row its resolver reads for tenant ``t1`` planted (M2's service is not what this measures)."""
    for service, token in _TOKENS.items():
        harness.su.execute(
            "INSERT INTO oaf.service_identities (service, token_hash) VALUES (%s, %s) "
            "ON CONFLICT DO NOTHING",
            (service, hashlib.sha256(token.encode()).hexdigest()),
        )
    harness.su.execute(
        "INSERT INTO m02_tenancy.tenants (id, name, kind, default_language, state) "
        "VALUES (%s, 't1', 'standard', 'en', 'active') ON CONFLICT (id) DO NOTHING",
        (to_uuid(harness.m01.tenant("t1"), "ten"),),
    )
    app = create_internal_app(harness.app_settings())
    async with app.router.lifespan_context(app):
        yield _Process(app)


async def test_the_deployed_listener_releases_a_bound_connection_secret_to_the_broker_only(
    harness: RealConnectionsHarness, process: _Process, caplog: pytest.LogCaptureFixture
) -> None:
    """The broker's call, through the deployed process, as ``runner`` under the run's forwarded
    credential: the bound connection's token is served; an unbound connection is
    ``vault.not_bound_to_run``; the same request from any other service is ``auth.forbidden``; and
    after the orchestrator revokes the run's credential at run end, it is refused.

    Throughout, nothing logged and nothing in the tenant's audit stream holds the token in any of
    the four forms the broker could inject (raw, ``Bearer``, the base64 ``x-access-token`` pair,
    ``Basic``). The control for the scan is that the token **was** served in this test, so an
    empty scan is not the scan of a flow that never reached the secret.
    """
    caplog.set_level(logging.DEBUG)  # the root logger: every logger propagates to it
    builder = await harness.context("t1", "session", "builder")
    bound = await harness.create_github_connection(builder, REPOSITORY, TOKEN)
    unbound = await harness.create_github_connection(builder, REPOSITORY, OTHER_TOKEN)
    run = await harness.run_context("t1", [bound])
    path = "/internal/m03/v1/credential_for_broker"

    served = await process.call(path, {"connection_id": bound}, service="runner", behalf=_pair(run))
    # Computed before the assert: pytest prints a comparison's operands, and one is the token.
    assert served.status_code == 200, _error(served)
    served_the_token = served.json()["fields"] == {"token": TOKEN}
    assert served_the_token, "the bound connection's token, to the broker"

    other = await process.call(
        path, {"connection_id": unbound}, service="runner", behalf=_pair(run)
    )
    assert (other.status_code, _error(other)) == (403, "vault.not_bound_to_run")

    for service in ("orchestrator", "auth"):
        foreign = await process.call(
            path, {"connection_id": bound}, service=service, behalf=_pair(run)
        )
        assert (foreign.status_code, _error(foreign)) == (403, "auth.forbidden"), service
        assert TOKEN not in foreign.text

    # Run end: the orchestrator revokes the run's own credential (M01, the thin slice).
    revoked = await process.call(
        "/internal/m01/v1/revoke_run_credential",
        {},
        service="orchestrator",
        behalf=_pair(run),
        mutating=True,
    )
    assert revoked.status_code == 200, revoked.text
    ended = await process.call(path, {"connection_id": bound}, service="runner", behalf=_pair(run))
    assert ended.status_code in (401, 403), ended.text
    assert TOKEN not in ended.text

    # The audit: one broker read, in the tenant's own stream, with the run and the connection.
    audit = harness.all_audit_rows(run.tenant_id)
    used = [row for action, row in audit if action == "vault.secret.used"]
    assert len(used) == 1, [a for a, _ in audit]
    assert "broker" in used[0] and bound in used[0] and run.actor.id in used[0]

    logs = [r.getMessage() for r in caplog.records] + [str(r.args) for r in caplog.records]
    for surface, texts in (
        ("logs", logs),
        ("audit", [row for _, row in audit]),
        ("refusals", [other.text, ended.text]),
    ):
        assert (surface, leaked(TOKEN, texts)) == (surface, [])


# ---------------------------------------------------------------- way 3 over the listener
#
# ``injection_for_run`` and ``revoke_minted_for_run`` (oaf-runner#4, oaf-kernel#150): the broker's
# injection and the orchestrator's run-end revocation, through the deployed process.


def _mark_enters_box(h: RealConnectionsHarness, connection_id: str) -> None:
    """The tenant admin's "enters the box" mark (6.3 way 3). No public operation sets it in phase
    2, so it is written here, exactly as the column will hold it."""
    h.su.execute(
        "UPDATE m05_tools.connections SET enters_box = true WHERE id = %s",
        (to_uuid(connection_id, "conn"),),
    )


async def test_the_deployed_listener_injects_only_a_marked_bound_connection_on_this_machine(
    harness: RealConnectionsHarness, process: _Process, caplog: pytest.LogCaptureFixture
) -> None:
    """Way 3 through the deployed process, as ``runner`` under the run's forwarded credential:
    a bound connection marked "enters the box" is served on a box of this machine, and every
    other case is refused with its own M03 code, nothing read.

    * a remote runner, ``vault.no_injection_on_remote_runner`` -- before the scope is read, so the
      same answer for an unbound connection;
    * a bound connection **without** the mark, ``vault.not_injectable`` -- the brokered way still
      serves that same connection, so the refusal is the mark and not the secret;
    * an unbound connection, ``vault.not_bound_to_run``;
    * the flag missing or not a boolean, a 422 from the declaration (``Field(strict=True)``), so it
      is never read as ``False``;
    * any other service, ``auth.forbidden``; a session of an admin of the tenant,
      ``auth.credential_kind_not_accepted``.

    Each refusal is paired with the admitted call, and the scan for the value in logs, audit and
    refusals runs over a flow that did serve it.
    """
    caplog.set_level(logging.DEBUG)
    builder = await harness.context("t1", "session", "builder")
    marked = await harness.create_github_connection(builder, REPOSITORY, TOKEN)
    plain = await harness.create_github_connection(builder, REPOSITORY, OTHER_TOKEN)
    unbound = await harness.create_github_connection(builder, REPOSITORY, OTHER_TOKEN)
    _mark_enters_box(harness, marked)
    _mark_enters_box(harness, unbound)
    run = await harness.run_context("t1", [marked, plain])
    path = "/internal/m03/v1/injection_for_run"

    def body(connection: str, remote: object = False) -> dict[str, object]:
        return {"connection_id": connection, "on_remote_runner": remote}

    served = await process.call(path, body(marked), service="runner", behalf=_pair(run))
    assert served.status_code == 200, _error(served)
    served_the_token = served.json()["fields"] == {"token": TOKEN}
    assert served_the_token, "the marked, bound connection's token, for the box's tmpfs"
    reads_after_serve = _reads(harness, run.tenant_id)
    assert reads_after_serve == [("M10", run.actor.id, "injection")]

    refusals: list[httpx.Response] = []
    for connection, remote, expected in (
        (marked, True, (403, "vault.no_injection_on_remote_runner")),
        (unbound, True, (403, "vault.no_injection_on_remote_runner")),
        (plain, False, (403, "vault.not_injectable")),
        (unbound, False, (403, "vault.not_bound_to_run")),
    ):
        refused = await process.call(
            path, body(connection, remote), service="runner", behalf=_pair(run)
        )
        assert (refused.status_code, _error(refused)) == expected, (connection, remote)
        refusals.append(refused)
    # The flag cannot be left out, nor be a truthy string a lax parser reads as anything.
    for flag in ({}, {"on_remote_runner": "false"}, {"on_remote_runner": 0}):
        malformed = await process.call(
            path, {"connection_id": marked, **flag}, service="runner", behalf=_pair(run)
        )
        assert malformed.status_code == 422, (flag, malformed.text)
        refusals.append(malformed)
    for service in ("orchestrator", "auth"):
        foreign = await process.call(path, body(marked), service=service, behalf=_pair(run))
        assert (foreign.status_code, _error(foreign)) == (403, "auth.forbidden"), service
        refusals.append(foreign)
    admin = await harness.context("t1", "session", "admin")
    as_admin = await process.call(path, body(marked), service="runner", behalf=_pair(admin))
    assert (as_admin.status_code, _error(as_admin)) == (403, "auth.credential_kind_not_accepted")
    refusals.append(as_admin)
    # Nothing was read for any refusal.
    assert _reads(harness, run.tenant_id) == reads_after_serve

    # The unmarked connection is still the broker's to use the brokered way: the mark decides.
    brokered = await process.call(
        "/internal/m03/v1/credential_for_broker",
        {"connection_id": plain},
        service="runner",
        behalf=_pair(run),
    )
    assert brokered.status_code == 200, _error(brokered)

    audit = harness.all_audit_rows(run.tenant_id)
    logs = [r.getMessage() for r in caplog.records] + [str(r.args) for r in caplog.records]
    for surface, texts in (
        ("logs", logs),
        ("audit", [row for _, row in audit]),
        ("refusals", [r.text for r in refusals]),
    ):
        assert (surface, leaked(TOKEN, texts)) == (surface, [])


async def test_injection_over_the_listener_never_reaches_another_workspaces_connection(
    harness: RealConnectionsHarness, process: _Process
) -> None:
    """A run of another tenant whose recorded scope names a marked connection of ``t1`` is refused
    by M5's read behind the wall (``vault.secret_not_found``), and nothing is read in either
    tenant; the control is the same connection injected for a run of its own tenant."""
    harness.su.execute(
        "INSERT INTO m02_tenancy.tenants (id, name, kind, default_language, state) "
        "VALUES (%s, 't2', 'standard', 'en', 'active') ON CONFLICT (id) DO NOTHING",
        (to_uuid(harness.m01.tenant("t2"), "ten"),),
    )
    owner = await harness.context("t1", "session", "builder")
    theirs = await harness.create_github_connection(owner, REPOSITORY, TOKEN)
    _mark_enters_box(harness, theirs)
    path = "/internal/m03/v1/injection_for_run"
    body = {"connection_id": theirs, "on_remote_runner": False}
    own = await harness.run_context("t1", [theirs])
    served = await process.call(path, body, service="runner", behalf=_pair(own))
    assert served.status_code == 200, _error(served)
    before = _reads(harness, owner.tenant_id)

    planted = await harness.run_context("t2", [theirs])
    refused = await process.call(path, body, service="runner", behalf=_pair(planted))
    assert (refused.status_code, _error(refused)) == (404, "vault.secret_not_found")
    assert TOKEN not in refused.text
    assert _reads(harness, owner.tenant_id) == before
    assert _reads(harness, planted.tenant_id) == []


async def test_the_deployed_listener_records_the_run_end_revocation_for_the_runs_own_id_only(
    harness: RealConnectionsHarness, process: _Process
) -> None:
    """``revoke_minted_for_run`` as ``orchestrator`` under the run's credential: its own run is
    recorded once (``vault.minted_tokens.revoked``, nothing minted in phase 2), a retry with the
    same idempotency key records nothing more, another run's id is ``auth.forbidden``, and the
    broker (``runner``) and ``auth`` are ``auth.forbidden`` by the caller set."""
    run = await harness.run_context("t1", [])
    other = await harness.run_context("t1", [])
    path = "/internal/m03/v1/revoke_minted_for_run"

    def revoked_rows() -> list[str]:
        return [
            row
            for action, row in harness.all_audit_rows(run.tenant_id)
            if action == "vault.minted_tokens.revoked"
        ]

    key = uuid.uuid4().hex
    first = await _call_with_key(process, path, {"run_id": run.actor.id}, run, key=key)
    assert first.status_code == 200, first.text
    assert len(revoked_rows()) == 1
    again = await _call_with_key(process, path, {"run_id": run.actor.id}, run, key=key)
    assert again.status_code == 200, again.text
    assert len(revoked_rows()) == 1, "a retried call is the stored answer, not a second record"

    foreign_run = await process.call(
        path, {"run_id": other.actor.id}, service="orchestrator", behalf=_pair(run), mutating=True
    )
    assert (foreign_run.status_code, _error(foreign_run)) == (403, "auth.forbidden")
    for service in ("runner", "auth"):
        foreign = await process.call(
            path, {"run_id": run.actor.id}, service=service, behalf=_pair(run), mutating=True
        )
        assert (foreign.status_code, _error(foreign)) == (403, "auth.forbidden"), service
    assert len(revoked_rows()) == 1


async def test_injection_is_refused_once_the_run_credential_is_revoked_at_run_end(
    harness: RealConnectionsHarness, process: _Process
) -> None:
    """The same run and the same marked, bound connection, before and after the orchestrator
    revokes the run's credential at run end: served before, refused after with nothing read and
    no value in the refusal."""
    builder = await harness.context("t1", "session", "builder")
    marked = await harness.create_github_connection(builder, REPOSITORY, TOKEN)
    _mark_enters_box(harness, marked)
    run = await harness.run_context("t1", [marked])
    path = "/internal/m03/v1/injection_for_run"
    body = {"connection_id": marked, "on_remote_runner": False}

    served = await process.call(path, body, service="runner", behalf=_pair(run))
    assert served.status_code == 200, _error(served)
    served_the_token = served.json()["fields"] == {"token": TOKEN}
    assert served_the_token
    reads = _reads(harness, run.tenant_id)

    revoked = await process.call(
        "/internal/m01/v1/revoke_run_credential",
        {},
        service="orchestrator",
        behalf=_pair(run),
        mutating=True,
    )
    assert revoked.status_code == 200, revoked.text
    ended = await process.call(path, body, service="runner", behalf=_pair(run))
    assert (ended.status_code, _error(ended)) == (401, "auth.unauthenticated"), ended.text
    assert TOKEN not in ended.text
    assert _reads(harness, run.tenant_id) == reads


async def _call_with_key(
    process: _Process, path: str, body: dict[str, object], run: TenantContext, *, key: str
) -> httpx.Response:
    """One orchestrator call under ``run``'s credential with a chosen idempotency key, so a
    retry can repeat it exactly."""
    headers = {
        AUTHORIZATION: f"Service {_TOKENS['orchestrator']}",
        SOURCE: "system",
        ON_BEHALF_OF: ";".join(_pair(run)),
        IDEMPOTENCY_KEY: key,
    }
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=process.app),  # type: ignore[arg-type]
        base_url="http://internal.test",
    ) as client:
        return await client.post(path, json=body, headers=headers)
