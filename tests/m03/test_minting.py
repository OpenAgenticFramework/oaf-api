# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Way 2, minted run credentials, beyond the contract suite's names (oaf-api#40): every refusal of
``mint_for_run``, ``revoke_minted`` and ``mintRunCredential``, the one-hour bound, the refusal of
OAuth connections, the race with run end, the record's wall and its encryption, and the log scan.

M5's spec is the harness's stand-in (``_RunReach``) and the kind ``planted_per_run`` its per-run
recipe: a fresh token per mint, from the connection's own secret. Every refusal is paired with the
same call admitted, so a door that refused everybody could not pass.
"""

import asyncio
import io
import logging
from datetime import UTC, datetime, timedelta

import httpx2 as httpx
import pytest
from fastapi import FastAPI, Request
from oaf_kernel.context import Actor, TenantContext, current_context
from oaf_kernel.contracts.m03_vault import MintedCredential, SecretValue
from oaf_kernel.db.scope import scoped_transaction
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m03_vault import DbRefused
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from oaf_api.m03_vault import crypto, minting
from oaf_api.m03_vault.routes import run_credentials_router
from tests.dbsupport import admin
from tests.m03.harness import RealVaultHarness

CONNECTION = "con_planted_mint"
PLANT = "tok-PLANT-minted-3c9e1f"


async def _code(step: object) -> str | None:
    try:
        await step  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


async def _run(
    harness: RealVaultHarness, tenant: str, connection: str = CONNECTION
) -> TenantContext:
    """A run with ``connection`` bound, whose secret the per-run recipe mints from."""
    admin_ctx = await harness.context(tenant, "session", "admin")
    secret = await harness.real.create_secret(
        admin_ctx,
        f"key-{new_id('con')}",
        SecretValue(kind="key_value", fields={"app_key": SecretStr("app-key-planted")}),
    )
    run = await harness.context(tenant, "run")
    await harness.bind_to_run(run, connection, secret.id)
    return run


async def _plant_secret(
    harness: RealVaultHarness, tenant: str, connection: str, value: SecretValue
) -> str:
    """The secret ``connection`` mints from, set to ``value``."""
    admin_ctx = await harness.context(tenant, "session", "admin")
    meta = await harness.real.create_secret(admin_ctx, f"planted-{new_id('sec')}", value)
    harness.reach.mint_from[(tenant, connection)] = meta.id
    return meta.id


def _token_set() -> SecretValue:
    return SecretValue(
        kind="oauth_token_set",
        fields={
            "access_token": SecretStr("ya29.shared-access-token"),
            "refresh_token": SecretStr("1//refresh"),
        },
    )


def _events(harness: RealVaultHarness, type_: str) -> list[dict[str, object]]:
    return [e.payload for e in harness.events() if e.type == type_]


# ---------------------------------------------------------------- the refusals, in order


async def test_mint_for_connection_not_bound_to_run_refused(harness: RealVaultHarness) -> None:
    tenant = await harness.tenant_with_key()
    run = await _run(harness, tenant)
    other = await _run(harness, tenant, "con_planted_other")
    # Another run's connection, and one nobody bound: the same answer, and M5 is never asked.
    for connection in ("con_planted_other", "con_planted_nobody"):
        assert await _code(harness.vault.mint_for_run(run, connection)) == (
            "vault.not_bound_to_run"
        )
    assert harness.reach.spec_calls == [] and harness.reads() == []
    assert await harness.minted_tokens(run.actor.id) == []
    # Admitted: the run's own connection, and the other run's own.
    await harness.vault.mint_for_run(run, CONNECTION)
    await harness.vault.mint_for_run(other, "con_planted_other")
    assert len(await harness.minted_tokens(run.actor.id)) == 1


async def test_mint_refuses_every_kind_but_run(harness: RealVaultHarness) -> None:
    tenant = await harness.tenant_with_key()
    run = await _run(harness, tenant)
    for kind, role in (("session", "owner"), ("api_key", None), ("job", None)):
        ctx = await harness.context(tenant, kind, role)  # type: ignore[arg-type]
        assert await _code(harness.vault.mint_for_run(ctx, CONNECTION)) == (
            "auth.credential_kind_not_accepted"
        ), kind
    assert harness.reach.spec_calls == []
    await harness.vault.mint_for_run(run, CONNECTION)


async def test_mint_refuses_oauth_connections_before_reading_the_token_set(
    harness: RealVaultHarness,
) -> None:
    """The 2026-11-18 ruling (design 6.3 way 2): a shared OAuth access token can be neither
    revoked nor scoped per run, so no OAuth connection mints. The kind is refused from M5's spec
    alone -- the token set is never read, nothing is refreshed, nothing is issued -- and a token
    set behind a kind that does mint is refused too, after the read, before any recipe runs."""
    tenant = await harness.tenant_with_key()
    run = await _run(harness, tenant)
    await _plant_secret(harness, tenant, CONNECTION, _token_set())
    for kind in ("google_oauth", "gmail", "github_oauth"):
        harness.reach.kind_of[CONNECTION] = kind
        assert await _code(harness.vault.mint_for_run(run, CONNECTION)) == (
            "vault.mint_not_supported"
        ), kind
    assert harness.reads() == [] and harness.reach.issued == []
    # The token set behind a registered per-run kind: read, refused, never handed to the recipe.
    harness.reach.kind_of.clear()
    assert await _code(harness.vault.mint_for_run(run, CONNECTION)) == "vault.mint_not_supported"
    assert harness.reach.issued == [] and _events(harness, "vault.secret.mint_failed") == []
    assert await harness.minted_tokens(run.actor.id) == []
    # Admitted: the same kind over a secret that is not a shared token set.
    harness.reach.mint_from.clear()
    await harness.vault.mint_for_run(run, CONNECTION)
    assert harness.reach.issued == [(tenant, CONNECTION)]


async def test_mint_for_key_kind_is_mint_not_supported(harness: RealVaultHarness) -> None:
    """M5's ``connection.cannot_mint`` (a pasted-key kind), and a kind M3 holds no per-run recipe
    for -- every shipped kind in phase 3 -- are both refused before the secret is read."""
    tenant = await harness.tenant_with_key()
    run = await _run(harness, tenant)
    harness.reach.unmintable.add(CONNECTION)
    assert await _code(harness.vault.mint_for_run(run, CONNECTION)) == "vault.mint_not_supported"
    harness.reach.unmintable.clear()
    harness.reach.kind_of[CONNECTION] = "github_token"
    assert await _code(harness.vault.mint_for_run(run, CONNECTION)) == "vault.mint_not_supported"
    assert harness.reads() == [] and harness.reach.issued == []
    assert await harness.minted_tokens(run.actor.id) == []
    harness.reach.kind_of.clear()
    await harness.vault.mint_for_run(run, CONNECTION)


async def test_production_vault_mints_for_no_kind(harness: RealVaultHarness) -> None:
    """A vault with no recipe registered -- what ``create_app`` builds in phase 3 -- refuses every
    connection with ``vault.mint_not_supported`` after the scope check, and reads nothing."""
    tenant = await harness.tenant_with_key()
    run = await _run(harness, tenant)
    harness.real.use_mint_recipes({})
    assert await _code(harness.vault.mint_for_run(run, "con_planted_nobody")) == (
        "vault.not_bound_to_run"
    )
    assert await _code(harness.vault.mint_for_run(run, CONNECTION)) == "vault.mint_not_supported"
    assert harness.reads() == []


async def test_mint_with_no_m5_spec_is_mint_not_supported(harness: RealVaultHarness) -> None:
    """An M5 with ``get_connection`` but no ``mint_spec`` (today's ``PostgresConnections``) mints
    nothing, after the scope check -- it does not skip the scope or answer unavailable."""

    class _BrokerOnly:
        get_connection = harness.reach.get_connection

    tenant = await harness.tenant_with_key()
    run = await _run(harness, tenant)
    harness.real.use_run_credentials(
        identity=harness.reach, providers=harness.reach, connections=_BrokerOnly()
    )
    assert await _code(harness.vault.mint_for_run(run, "con_planted_nobody")) == (
        "vault.not_bound_to_run"
    )
    assert await _code(harness.vault.mint_for_run(run, CONNECTION)) == "vault.mint_not_supported"
    harness.real.use_run_credentials(
        identity=harness.reach, providers=harness.reach, connections=harness.reach
    )
    await harness.vault.mint_for_run(run, CONNECTION)


async def test_mint_refused_when_the_run_ends_during_the_read(harness: RealVaultHarness) -> None:
    tenant = await harness.tenant_with_key()
    run = await _run(harness, tenant)
    reach = harness.reach
    real_scope = reach.run_scope
    calls = 0

    async def ends_after_first(ctx: TenantContext, run_id: str) -> object:
        nonlocal calls
        calls += 1
        if calls > 1:
            reach.connections[run.actor.id] = set()  # M1 now answers the run's scope empty
        return await real_scope(ctx, run_id)

    reach.run_scope = ends_after_first  # type: ignore[method-assign]
    try:
        assert await _code(harness.vault.mint_for_run(run, CONNECTION)) == (
            "vault.not_bound_to_run"
        )
    finally:
        reach.run_scope = real_scope  # type: ignore[method-assign]
    assert calls == 2
    assert await harness.minted_tokens(run.actor.id) == []


# ---------------------------------------------------------------- the race with run end


async def test_mint_refused_when_run_end_commits_between_scope_check_and_insert(
    harness: RealVaultHarness,
) -> None:
    """Two transactions: run end's revoke-all commits after the mint's last scope check and before
    its insert. The insert re-checks under the run's lock, finds minting closed, and stores
    nothing -- so no live record outlives run end."""
    tenant = await harness.tenant_with_key()
    run = await _run(harness, tenant)
    reach = harness.reach
    real_scope = reach.run_scope
    calls = 0

    async def run_ends_after_the_last_check(ctx: TenantContext, run_id: str) -> object:
        nonlocal calls
        calls += 1
        scope = await real_scope(ctx, run_id)
        if calls == 2:  # the mint's re-check has passed; run end commits now, in its own txn
            await harness.vault.revoke_minted_for_run(run, run.actor.id)
        return scope

    reach.run_scope = run_ends_after_the_last_check  # type: ignore[method-assign]
    try:
        assert await _code(harness.vault.mint_for_run(run, CONNECTION)) == (
            "vault.not_bound_to_run"
        )
    finally:
        reach.run_scope = real_scope  # type: ignore[method-assign]
    assert calls == 2 and reach.issued == [(tenant, CONNECTION)]
    assert await harness.minted_tokens(run.actor.id) == []
    # And every later mint of the run is refused the same way; another run is not.
    assert await _code(harness.vault.mint_for_run(run, CONNECTION)) == "vault.not_bound_to_run"
    other = await _run(harness, tenant)
    await harness.vault.mint_for_run(other, CONNECTION)


async def test_mint_waits_on_run_end_holding_the_runs_lock(harness: RealVaultHarness) -> None:
    """The lock itself: while run end's transaction holds the run's lock (and has not committed
    its mark), the mint's insert waits; once run end commits, the mint is refused. Without the
    lock the insert would not wait and would commit a live record beside run end's."""
    tenant = await harness.tenant_with_key()
    run = await _run(harness, tenant)
    tenant_uuid, run_uuid = to_uuid(tenant, "ten"), to_uuid(run.actor.id, "run")
    holding, release = asyncio.Event(), asyncio.Event()

    async def run_end_in_flight() -> None:
        async with scoped_transaction(harness.app, run) as conn:
            await conn.execute(text(minting.RUN_LOCK), {"t": tenant_uuid, "r": run_uuid})
            await conn.execute(
                text(
                    "INSERT INTO m03_vault.minting_closed (tenant_id, run_id, closed_at) "
                    "VALUES (:t, :r, now())"
                ),
                {"t": tenant_uuid, "r": run_uuid},
            )
            holding.set()
            await release.wait()

    ender = asyncio.create_task(run_end_in_flight())
    await holding.wait()
    mint = asyncio.create_task(_code(harness.vault.mint_for_run(run, CONNECTION)))
    await asyncio.sleep(1.0)
    assert not mint.done(), "the mint's insert did not wait for run end's lock"
    release.set()
    await ender
    assert await asyncio.wait_for(mint, 30) == "vault.not_bound_to_run"
    assert await harness.minted_tokens(run.actor.id) == []


async def test_mint_that_wins_the_lock_is_revoked_by_run_end(harness: RealVaultHarness) -> None:
    """The other order: a mint that commits first is revoked by the run end that follows."""
    tenant = await harness.tenant_with_key()
    run = await _run(harness, tenant)
    await harness.vault.mint_for_run(run, CONNECTION)
    await harness.vault.revoke_minted_for_run(run, run.actor.id)
    [(_, _, revoked)] = await harness.minted_tokens(run.actor.id)
    assert revoked is not None


# ---------------------------------------------------------------- at most an hour


async def test_minted_expiry_is_at_most_an_hour_for_every_expiry(
    harness: RealVaultHarness,
) -> None:
    """``expires_at - issued_at <= 1 h`` whichever bound is the nearest: the token's own expiry,
    the spec's (M5's ``max_ttl_s`` is at most an hour by its type), or the hour itself -- which M3
    holds even against a spec that claims longer."""
    tenant = await harness.tenant_with_key()
    now = harness.now
    cases = {
        "token lives two hours": (timedelta(hours=2), None, timedelta(hours=1)),
        "token lives a day": (timedelta(days=1), None, timedelta(hours=1)),
        "token lives 30 minutes": (timedelta(minutes=30), None, timedelta(minutes=30)),
        "spec bounds it at 10 minutes": (timedelta(hours=2), 600, timedelta(minutes=10)),
        "spec claims two hours": (timedelta(days=1), 7200, timedelta(hours=1)),
    }
    for index, (name, (token_life, ttl, expected)) in enumerate(cases.items()):
        connection = f"con_planted_{index}"
        run = await _run(harness, tenant, connection)
        harness.reach.token_life, harness.reach.lax_ttl_s = token_life, ttl
        minted = await harness.vault.mint_for_run(run, connection)
        assert minted.expires_at - now == expected, name
        [(_, recorded, _)] = await harness.minted_tokens(run.actor.id)
        assert recorded == minted.expires_at, name
    with admin(harness.database) as c:
        lives = c.execute("SELECT expires_at - issued_at FROM m03_vault.minted_tokens").fetchall()
    assert len(lives) == len(cases) and all(life <= timedelta(hours=1) for (life,) in lives)


async def test_minted_tokens_table_refuses_a_life_over_an_hour(harness: RealVaultHarness) -> None:
    """The ``CHECK`` holds the hour whatever the code computed, for the cluster admin too."""
    tenant = await harness.tenant_with_key()
    run = await _run(harness, tenant)
    minted = await harness.vault.mint_for_run(run, CONNECTION)
    record = to_uuid(minted.id or "", "mnt")
    async with harness.rooted() as conn:
        await conn.execute(
            text(
                "UPDATE m03_vault.minted_tokens SET expires_at = issued_at + interval '1 hour' "
                "WHERE id = :id"
            ),
            {"id": record},
        )
    with pytest.raises(DBAPIError, match="check"):
        async with harness.rooted() as conn:
            await conn.execute(
                text(
                    "UPDATE m03_vault.minted_tokens SET expires_at = issued_at + "
                    "interval '1 hour 1 second' WHERE id = :id"
                ),
                {"id": record},
            )


# ---------------------------------------------------------------- needs attention


async def test_provider_refusal_is_needs_attention_and_mints_nothing(
    harness: RealVaultHarness,
) -> None:
    tenant = await harness.tenant_with_key()
    run = await _run(harness, tenant)
    secret = harness.reach.connection_rows[(tenant, CONNECTION)][0]
    await harness.break_connection(CONNECTION)
    assert await _code(harness.vault.mint_for_run(run, CONNECTION)) == (
        "vault.connection_needs_attention"
    )
    assert _events(harness, "vault.secret.mint_failed") == [
        {
            "secret_id": secret,
            "connection_id": CONNECTION,
            "run_id": run.actor.id,
            "reason_key": "vault.connection_needs_attention",
        }
    ]
    assert harness.reach.attention == [(tenant, CONNECTION, "mint_refused")]
    assert await harness.minted_tokens(run.actor.id) == []
    harness.reach.broken.clear()
    await harness.vault.mint_for_run(run, CONNECTION)
    assert len(await harness.minted_tokens(run.actor.id)) == 1


async def test_secret_gone_is_needs_attention(harness: RealVaultHarness) -> None:
    tenant = await harness.tenant_with_key()
    run = await _run(harness, tenant)
    harness.reach.mint_from[(tenant, CONNECTION)] = from_uuid(to_uuid(new_id("sec"), "sec"), "sec")
    assert await _code(harness.vault.mint_for_run(run, CONNECTION)) == (
        "vault.connection_needs_attention"
    )
    assert [p["connection_id"] for p in _events(harness, "vault.secret.mint_failed")] == [
        CONNECTION
    ]
    assert harness.reach.issued == []


# ---------------------------------------------------------------- the record


async def test_minted_value_never_logged_or_returned_twice(
    harness: RealVaultHarness, masked_caplog: pytest.LogCaptureFixture
) -> None:
    """The token leaves once, as ``mint_for_run``'s answer. It is in no log line (the masked
    handlers and the unmasked control both scanned), no audit entry, no event, no secret answer,
    no row in clear, and no later call returns it."""
    raw = io.StringIO()
    unmasked = logging.StreamHandler(raw)
    logging.getLogger().addHandler(unmasked)
    try:
        with masked_caplog.at_level(logging.DEBUG):
            tenant = await harness.tenant_with_key()
            run = await _run(harness, tenant)
            harness.reach.next_token = PLANT
            minted = await harness.vault.mint_for_run(run, CONNECTION)
            await harness.vault.revoke_minted_for_run(run, run.actor.id)
            admin_ctx = await harness.context(tenant, "session", "admin")
            listed = await harness.real.list_secrets(admin_ctx, PageParams())
            logging.getLogger("oaf.m03").info("minted %s", PLANT)  # the masking control
    finally:
        logging.getLogger().removeHandler(unmasked)
    assert minted.value.get_secret_value() == PLANT
    assert PLANT not in repr(minted) and PLANT not in str(minted)
    assert PLANT not in masked_caplog.text and "minted" in masked_caplog.text
    assert PLANT not in raw.getvalue().replace(f"minted {PLANT}", "")
    assert all(PLANT not in repr(e) for e in harness.audit())
    assert all(PLANT not in repr(e.payload) for e in harness.events())
    assert PLANT not in repr(listed)
    with admin(harness.database) as c:
        rows = c.execute("SELECT * FROM m03_vault.minted_tokens").fetchall()
    assert rows and all(PLANT.encode() not in bytes(str(r), "utf-8") for r in rows)
    assert all(
        PLANT.encode() not in bytes(cell)
        for r in rows
        for cell in r
        if isinstance(cell, (bytes, memoryview))
    )


async def test_minted_token_is_sealed_to_its_record(harness: RealVaultHarness) -> None:
    """The stored ciphertext opens under the tenant key with its own record's associated data, and
    not with another record's: a ciphertext moved between records is unreadable."""
    tenant = await harness.tenant_with_key()
    run = await _run(harness, tenant)
    first = await harness.vault.mint_for_run(run, CONNECTION)
    second = await harness.vault.mint_for_run(run, CONNECTION)
    tenant_uuid = to_uuid(tenant, "ten")
    with admin(harness.database) as c:
        rows = {
            r[0]: r[1:]
            for r in c.execute(
                "SELECT m.id, m.key_version, m.nonce, m.ciphertext, k.master_key_id, k.wrapped_dek "
                "FROM m03_vault.minted_tokens m JOIN m03_vault.tenant_keys k "
                "ON k.tenant_id = m.tenant_id AND k.key_version = m.key_version"
            ).fetchall()
        }
    one, two = to_uuid(first.id or "", "mnt"), to_uuid(second.id or "", "mnt")
    version, nonce, ciphertext, master, wrapped = rows[one]
    dek = harness.master.unwrap(
        master, bytes(wrapped), crypto.tenant_key_aad(str(tenant_uuid), version)
    )
    opened = crypto.open_sealed(
        dek,
        bytes(nonce),
        bytes(ciphertext),
        crypto.minted_token_aad(str(tenant_uuid), str(one), version),
    )
    assert opened.decode() == first.value.get_secret_value()
    with pytest.raises(crypto.Unopenable):
        crypto.open_sealed(
            dek,
            bytes(nonce),
            bytes(ciphertext),
            crypto.minted_token_aad(str(tenant_uuid), str(two), version),
        )


async def test_minted_tokens_wall(harness: RealVaultHarness) -> None:
    """Another tenant's credentials see none of the records; a delegation and a ``file_link`` none
    either, even of their own tenant; the tenant's own session sees them."""
    tenant, stranger = await harness.tenant_with_key(), await harness.tenant_with_key()
    run = await _run(harness, tenant)
    await harness.vault.mint_for_run(run, CONNECTION)
    count = "SELECT count(*) FROM m03_vault.minted_tokens"
    own = await harness.context(tenant, "session", "admin")
    assert await harness.rows_as(own, count) == [(1,)]
    assert await harness.rows_as(run, count) == [(1,)]
    for kind in ("session", "run", "job"):
        ctx = await harness.context(stranger, kind, "owner" if kind == "session" else None)  # type: ignore[arg-type]
        assert await harness.rows_as(ctx, count) == [(0,)], kind
    delegation = await harness.context(tenant, "delegation")
    try:
        seen = await harness.rows_as(delegation, count)
    except DbRefused:
        seen = [(0,)]
    assert seen == [(0,)]


# ---------------------------------------------------------------- revoke_minted (start-scoped)


async def test_revoke_minted_is_all_or_nothing_and_own_run_only(harness: RealVaultHarness) -> None:
    tenant = await harness.tenant_with_key()
    run, other = await _run(harness, tenant), await _run(harness, tenant)
    live = await harness.vault.mint_for_run(run, CONNECTION)
    failed_start = await harness.vault.mint_for_run(run, CONNECTION)
    theirs = await harness.vault.mint_for_run(other, CONNECTION)
    stranger_tenant = await harness.tenant_with_key()
    stranger = await _run(harness, stranger_tenant)
    elsewhere = await harness.vault.mint_for_run(stranger, CONNECTION)
    refused = {
        "another run's record": [failed_start.id, theirs.id],
        "another tenant's record": [failed_start.id, elsewhere.id],
        "an id this tenant does not have": [failed_start.id, new_id("mnt")],
        "not an mnt id": [failed_start.id, "run_planted"],
    }
    for name, ids in refused.items():
        assert await _code(harness.vault.revoke_minted(run, ids)) == "auth.forbidden", name
    assert [r for _, _, r in await harness.minted_tokens(run.actor.id)] == [None, None]
    admin_ctx = await harness.context(tenant, "session", "admin")
    assert await _code(harness.vault.revoke_minted(admin_ctx, [failed_start.id])) == (
        "auth.credential_kind_not_accepted"
    )
    # Admitted: exactly the failed start's record; the live box keeps its own.
    await harness.vault.revoke_minted(run, [failed_start.id])
    states = {
        m: r
        for m, (_, _, r) in zip(
            (live.id, failed_start.id), await harness.minted_tokens(run.actor.id), strict=True
        )
    }
    assert states[live.id] is None and states[failed_start.id] is not None
    # Already revoked keeps its first stamp.
    harness.now += timedelta(minutes=5)
    await harness.vault.revoke_minted(run, [failed_start.id])
    [_, (_, _, again)] = await harness.minted_tokens(run.actor.id)
    assert again == states[failed_start.id]
    assert [r for _, _, r in await harness.minted_tokens(other.actor.id)] == [None]


async def test_revoke_minted_for_run_stamps_once(harness: RealVaultHarness) -> None:
    tenant = await harness.tenant_with_key()
    run = await _run(harness, tenant)
    await harness.vault.mint_for_run(run, CONNECTION)
    await harness.vault.revoke_minted_for_run(run, run.actor.id)
    [(_, _, first)] = await harness.minted_tokens(run.actor.id)
    harness.now += timedelta(minutes=1)
    await harness.vault.revoke_minted_for_run(run, run.actor.id)
    [(_, _, second)] = await harness.minted_tokens(run.actor.id)
    assert first is not None and second == first
    counts = [e.after for e in harness.audit() if e.action == "vault.minted_tokens.revoked"]
    assert counts == [{"revoked": 1}, {"revoked": 0}]


# ---------------------------------------------------------------- mintRunCredential


async def test_mint_run_credential_route_refuses_other_kinds_before_the_vault() -> None:
    """The route's own kind check, measured with a vault that records every call: a session, a
    key or a job never reaches ``mint_for_run``; a run does."""
    asked: list[str] = []

    class _Recording:
        async def mint_for_run(self, ctx: TenantContext, connection_id: str) -> MintedCredential:
            asked.append(ctx.credential)
            return MintedCredential(
                value=SecretStr("tok"), expires_at=datetime(2030, 1, 1, tzinfo=UTC)
            )

    app = FastAPI()
    install_error_handler(app)
    app.include_router(run_credentials_router(_Recording()), prefix="/v1")
    holder: dict[str, TenantContext] = {}

    async def context(request: Request) -> TenantContext:
        return holder["ctx"]

    app.dependency_overrides[current_context] = context
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://api") as client:
        for kind in ("session", "api_key", "job", "delegation", "run"):
            holder["ctx"] = TenantContext(
                tenant_id=new_id("ten"),
                actor=Actor(kind="run" if kind == "run" else "user", id=new_id("usr")),
                credential=kind,  # type: ignore[arg-type]
                credential_hash=SecretStr("h"),
                source="ui",
                request_id=new_id("req"),
            )
            await client.post("/v1/run-credentials", json={"connection_id": CONNECTION})
    assert asked == ["run"]


async def test_mint_run_credential_route(harness: RealVaultHarness) -> None:
    """``POST /v1/run-credentials``: a ``run`` credential only, a body that names nothing but the
    connection, the vault's refusals passed through, and ``{value, expires_at}`` back."""
    app = FastAPI()
    install_error_handler(app)
    app.include_router(run_credentials_router(harness.real), prefix="/v1")
    holder: dict[str, TenantContext] = {}

    async def context(request: Request) -> TenantContext:
        return holder["ctx"]

    app.dependency_overrides[current_context] = context
    tenant = await harness.tenant_with_key()
    run = await _run(harness, tenant)
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://api") as client:
        for kind, role in (("session", "owner"), ("api_key", None), ("job", None)):
            holder["ctx"] = await harness.context(tenant, kind, role)  # type: ignore[arg-type]
            response = await client.post("/v1/run-credentials", json={"connection_id": CONNECTION})
            assert (response.status_code, response.json()["error"]["code"]) == (
                403,
                "auth.credential_kind_not_accepted",
            ), kind
        assert harness.reach.mint_from == {}
        holder["ctx"] = run
        response = await client.post(
            "/v1/run-credentials", json={"connection_id": CONNECTION, "run_id": "run_x"}
        )
        assert response.status_code in (400, 422)
        response = await client.post(
            "/v1/run-credentials", json={"connection_id": "con_planted_nobody"}
        )
        assert (response.status_code, response.json()["error"]["code"]) == (
            403,
            "vault.not_bound_to_run",
        )
        response = await client.post("/v1/run-credentials", json={"connection_id": CONNECTION})
        assert response.status_code == 200, response.text
        body = response.json()
    assert set(body) == {"value", "expires_at"} and body["value"]
    [(_, recorded, _)] = await harness.minted_tokens(run.actor.id)
    assert datetime.fromisoformat(body["expires_at"]) == recorded


# ---------------------------------------------------------------- the destructions


def _minted_count(harness: RealVaultHarness, tenant: str) -> int:
    with admin(harness.database) as c:
        row = c.execute(
            "SELECT count(*) FROM m03_vault.minted_tokens WHERE tenant_id = %s",
            (to_uuid(tenant, "ten"),),
        ).fetchone()
    assert row is not None
    return int(row[0])


async def test_both_key_destructions_remove_the_minted_records(harness: RealVaultHarness) -> None:
    """``minted_tokens`` references the key versions ``ON DELETE RESTRICT``: a buyer's deletion
    (A72) and a tenant's own (``destroy_tenant_keys``) would each fail for any tenant that ever
    minted unless they delete the records first. The publisher's own records are untouched."""
    publisher, buyer, alone = [await harness.tenant_with_key() for _ in range(3)]
    for tenant in (publisher, buyer, alone):
        await harness.vault.mint_for_run(await _run(harness, tenant), CONNECTION)
    pub = await harness.context(publisher, "session", "owner")
    row = await harness.lifecycle_row(op="delete", target=buyer, by="publisher")
    await harness.vault.destroy_tenant_keys_for(pub, row)
    assert await harness.tenant_key_versions(buyer) == [] and _minted_count(harness, buyer) == 0
    owner = await harness.context(alone, "session", "owner")
    await harness.real.destroy_tenant_keys(owner)
    assert await harness.tenant_key_versions(alone) == [] and _minted_count(harness, alone) == 0
    assert _minted_count(harness, publisher) == 1
