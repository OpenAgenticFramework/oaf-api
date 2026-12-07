# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's OAuth connections and their refresh (oaf-api#43, phase 3 Task 2a; R6, R18, R28; P3S-2).

The names the ticket lists, against the real M5, M3, M1 and M13 on a real database, with M10's two
token requests in memory (``FakeTokenEndpoint``). Every refusal is paired with the same call
admitted, so a check that refused everybody could not pass.
"""

import base64
import hashlib
import json
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import pytest
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.testing.m01_identity import DbRefused
from sqlalchemy import text

from oaf_api.m05_tools.oauth import PROVIDERS, pkce_verifier
from oaf_api.m05_tools.refresh_worker import OAuthRefreshWorker
from oaf_api.m05_tools.types import CreateConnectionRequest, StartConnectionOAuthRequest
from tests.m05.harness import (
    PLANTED_ACCESS,
    PLANTED_REFRESH,
    UI_ORIGIN,
    RealConnectionsHarness,
    github_request,
    token_answer,
)

TOKEN = "ghp_plantedOAuthTicketToken0123456789abcdef"


async def _code(awaitable: object) -> str | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


async def _admin(harness: RealConnectionsHarness, tenant: str = "t1"):  # type: ignore[no-untyped-def]
    return await harness.context(tenant, "session", "admin")


async def _token_set(harness: RealConnectionsHarness, connection_id: str) -> dict[str, str]:
    """What M3 holds for the connection, read back through M5's own door."""
    admin = await _admin(harness)
    info_row = harness.su.execute(
        "SELECT secret_id FROM m05_tools.connections WHERE id = %s",
        (to_uuid(connection_id, "conn"),),
    ).fetchone()
    assert info_row is not None and info_row[0] is not None
    value = await harness.vault.for_module("M5").use_secret(
        admin, from_uuid(info_row[0], "sec"), "connection_test"
    )
    return {k: v.get_secret_value() for k, v in value.fields.items()}


def _credential_rows(harness: RealConnectionsHarness, kind: str) -> list[tuple[object, ...]]:
    return [
        tuple(r)
        for r in harness.su.execute(
            "SELECT credential_id, revoked, bound_scope FROM oaf.credentials "
            "WHERE kind = 'job' AND bound_source_kind = %s ORDER BY created_at",
            (kind,),
        ).fetchall()
    ]


async def _consented(harness: RealConnectionsHarness) -> str:
    admin = await _admin(harness)
    setup = await harness.create_oauth_connection(admin)
    assert (
        await harness.oauth_callback(await harness.oauth_start(admin, setup.connection_id))
    ).error_code is None
    return setup.connection_id


# ---------------------------------------------------------------- the callback (R28)


async def test_oauth_callback_refuses_unknown_or_expired_state(
    harness: RealConnectionsHarness,
) -> None:
    """Unknown, too short, expired after its 10 minutes: one error, nothing exchanged, the empty
    token set untouched. A fresh state on the same connection is the control."""
    admin = await _admin(harness)
    setup = await harness.create_oauth_connection(admin)
    state = await harness.oauth_start(admin, setup.connection_id)
    before = await _token_set(harness, setup.connection_id)
    assert set(before) == {"pending"}
    for bad in ("state-nobody-issued-0123", "short", ""):
        refused = await harness.oauth_callback(bad)
        assert (refused.error_code, refused.credential) == ("connection.oauth_state_invalid", None)
    await harness.advance(timedelta(minutes=10, seconds=1))
    expired = await harness.oauth_callback(state)
    assert (expired.error_code, expired.credential) == ("connection.oauth_state_invalid", None)
    assert harness.tokens.requests == []
    assert await _token_set(harness, setup.connection_id) == before
    assert _credential_rows(harness, "oauth_flow") == []  # no credential was minted for any
    fresh = await harness.oauth_start(admin, setup.connection_id)
    assert (await harness.oauth_callback(fresh)).error_code is None
    assert await _token_set(harness, setup.connection_id) == {
        "access_token": PLANTED_ACCESS,
        "refresh_token": PLANTED_REFRESH,
    }


async def test_oauth_callback_state_is_single_use(harness: RealConnectionsHarness) -> None:
    """A replayed callback URL is refused and changes nothing: no second exchange, the token set
    the first callback stored is the one M3 still holds, and no second credential exists."""
    admin = await _admin(harness)
    setup = await harness.create_oauth_connection(admin)
    state = await harness.oauth_start(admin, setup.connection_id)
    first = await harness.oauth_callback(state)
    assert first.error_code is None and first.credential is not None
    stored = await _token_set(harness, setup.connection_id)
    harness.tokens.answer = token_answer(
        200, json.dumps({"access_token": "attacker-token"}).encode()
    )
    replay = await harness.oauth_callback(state, code="code-replayed")
    assert (replay.error_code, replay.credential) == ("connection.oauth_state_invalid", None)
    assert len(harness.tokens.requests) == 1
    assert await _token_set(harness, setup.connection_id) == stored
    assert len(_credential_rows(harness, "oauth_flow")) == 1


async def test_oauth_callback_credential_reaches_only_its_flows_secrets(
    harness: RealConnectionsHarness,
) -> None:
    """The bound credential, read back before its token store spends it: ``secret.use`` of the
    app's client secret only, ``secret.replace`` of the connection's token set only, and no
    connection of the tenant through ``connection.use``."""
    admin = await _admin(harness)
    setup = await harness.create_oauth_connection(admin)
    other = await harness.connections.create(admin, github_request("acme/site", TOKEN))
    other_secret = (await harness.connections.get_connection(admin, other.id)).secret_id
    conn_secret = harness.su.execute(
        "SELECT secret_id FROM m05_tools.connections WHERE id = %s",
        (to_uuid(setup.connection_id, "conn"),),
    ).fetchone()[0]
    conn_handle = from_uuid(conn_secret, "sec")
    harness.tokens.raises = ApiError("platform.unavailable", status=503)  # stop before the store
    probe: dict[str, str | None] = {}
    original = harness.oauth._exchange_and_store

    async def probing(ctx, flow, state, code):  # type: ignore[no-untyped-def]
        probe["client use"] = await harness.secret_access(ctx, setup.client_secret_id, "use")
        probe["client replace"] = await harness.secret_access(
            ctx, setup.client_secret_id, "replace"
        )
        probe["token use"] = await harness.secret_access(ctx, conn_handle, "use")
        probe["other use"] = await harness.secret_access(ctx, other_secret, "use")
        probe["other replace"] = await harness.secret_access(ctx, other_secret, "replace")
        probe["connection use"] = await _code(harness.connections.get_connection(ctx, other.id))
        return await original(ctx, flow, state, code)

    harness.oauth._exchange_and_store = probing  # type: ignore[method-assign]
    await harness.oauth_callback(await harness.oauth_start(admin, setup.connection_id))
    assert probe == {
        "client use": None,
        "client replace": "auth.forbidden",
        "token use": "auth.forbidden",
        "other use": "auth.forbidden",
        "other replace": "auth.forbidden",
        "connection use": "auth.forbidden",
    }


async def test_oauth_callback_credential_revoked_after_token_store(
    harness: RealConnectionsHarness,
) -> None:
    """The credential is revoked **in the transaction that stores the tokens**: once the callback
    has answered, its row is revoked and the tokens are stored, and it reaches nothing. A callback
    that ends without a store (the provider grants nothing) revokes it too."""
    admin = await _admin(harness)
    setup = await harness.create_oauth_connection(admin)
    done = await harness.oauth_callback(await harness.oauth_start(admin, setup.connection_id))
    assert done.credential is not None
    rows = _credential_rows(harness, "oauth_flow")
    assert len(rows) == 1 and rows[0][1] is True
    # The store, the spend and the connection's record of the consent are one transaction: the
    # token set, the revocation and the connection row were written by the same transaction id.
    xacts = harness.su.execute(
        "SELECT count(DISTINCT xmin::text) FROM ("
        "SELECT xmin FROM oaf.credentials WHERE bound_source_kind = 'oauth_flow' "
        "UNION ALL SELECT xmin FROM m03_vault.secrets WHERE id = (SELECT secret_id FROM "
        "m05_tools.connections WHERE id = %s) "
        "UNION ALL SELECT xmin FROM m05_tools.connections WHERE id = %s) t",
        (to_uuid(setup.connection_id, "conn"), to_uuid(setup.connection_id, "conn")),
    ).fetchone()
    assert xacts is not None and xacts[0] == 1
    assert (await _token_set(harness, setup.connection_id))["access_token"] == PLANTED_ACCESS
    assert await harness.secret_access(done.credential, setup.client_secret_id, "use") is not None
    # Ended without a store: denied by the provider.
    harness.tokens.answer = token_answer(400, b'{"error":"invalid_grant"}')
    denied = await harness.oauth_callback(await harness.oauth_start(admin, setup.connection_id))
    assert denied.error_code == "connection.oauth_denied"
    assert all(r[1] is True for r in _credential_rows(harness, "oauth_flow"))


async def test_oauth_code_exchange_goes_through_proxy_in_oauth_exchange_mode_without_tenant_credential(  # noqa: E501
    harness: RealConnectionsHarness,
) -> None:
    """One request, mode ``oauth_exchange``, no tenant credential, POST to the token endpoint the
    flow recorded, carrying the code and a verifier whose S256 is the challenge the authorize URL
    named; the tenant-mode proxy saw nothing."""
    admin = await _admin(harness)
    setup = await harness.create_oauth_connection(admin)
    url = await harness.oauth.start(
        admin,
        setup.connection_id,
        StartConnectionOAuthRequest(oauth_app="tenant", redirect_after=f"{UI_ORIGIN}/x"),
    )
    query = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
    assert url.startswith(PROVIDERS["google"].authorize_url)
    assert query["code_challenge_method"] == "S256" and query["redirect_uri"].endswith(
        "/v1/connections/oauth/callback"
    )
    assert "planted-client-secret" not in url
    assert (await harness.oauth_callback(query["state"], code="code-1")).error_code is None
    assert harness.egress.requests == []
    [request] = harness.tokens.requests
    assert (request.mode, request.tenant_credential, request.url) == (
        "oauth_exchange",
        False,
        PROVIDERS["google"].token_url,
    )
    assert request.form["code"] == "code-1" and request.form["grant_type"] == "authorization_code"
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(request.form["code_verifier"].encode()).digest())
        .decode()
        .rstrip("=")
    )
    assert challenge == query["code_challenge"]
    secret = harness.su.execute(
        "SELECT pkce_secret FROM m05_tools.oauth_flows WHERE state_hash = %s",
        (hashlib.sha256(query["state"].encode()).hexdigest(),),
    ).fetchone()
    assert secret is not None and secret[0] is not None
    assert request.form["code_verifier"] == pkce_verifier(bytes(secret[0]), query["state"])


async def test_pkce_verifier_cannot_be_recomputed_from_state_and_client_secret(
    harness: RealConnectionsHarness,
) -> None:
    """Review round 1: the verifier comes from 32 random bytes of the flow's own, held only in its
    row, never from the client secret. Whoever knows the client secret and holds the state (the
    redirect an attacker intercepts) computes nothing that matches, and two flows' secrets
    differ."""
    import hmac

    admin = await _admin(harness)
    setup = await harness.create_oauth_connection(admin)
    client_secret = "planted-client-secret-google-0123456789"
    states = [await harness.oauth_start(admin, setup.connection_id) for _ in range(2)]
    secrets_ = []
    for state in states:
        row = harness.su.execute(
            "SELECT pkce_secret FROM m05_tools.oauth_flows WHERE state_hash = %s",
            (hashlib.sha256(state.encode()).hexdigest(),),
        ).fetchone()
        assert row is not None and row[0] is not None and len(bytes(row[0])) == 32
        secrets_.append(bytes(row[0]))
    assert secrets_[0] != secrets_[1]
    assert (await harness.oauth_callback(states[1], code="code-x")).error_code is None
    verifier = harness.tokens.requests[-1].form["code_verifier"]
    assert verifier == pkce_verifier(secrets_[1], states[1])
    for label in (b"oaf-pkce-v1\x00", b"oaf-pkce-v2\x00", b""):
        guess = hmac.new(client_secret.encode(), label + states[1].encode(), hashlib.sha256)
        assert base64.urlsafe_b64encode(guess.digest()).decode().rstrip("=") != verifier
    assert client_secret not in verifier


async def test_latest_flow_wins_and_tokens_match_the_recorded_app(
    harness: RealConnectionsHarness,
) -> None:
    """Review round 1: two flows on one connection through two different apps. Only the latest
    start's callback stores anything, and what it stores -- the token set and the app recorded
    beside it -- comes from one consent. The earlier flow, completed before or after, is refused
    and changes nothing."""
    from oaf_api.m05_tools.types import CreateOAuthAppRequest

    admin = await _admin(harness)
    setup = await harness.create_oauth_connection(admin)  # through the first Google app
    first_app, _ = await harness.oauth_app(admin)
    early = await harness.oauth_start(admin, setup.connection_id)
    second = await harness.oauth.create_app(
        admin,
        CreateOAuthAppRequest(
            provider="google",
            client_id="client-second.apps.example",
            client_secret="planted-client-secret-second-0123",
        ),
    )
    late = await harness.oauth_start(admin, setup.connection_id)  # the newest app: the second
    before = await _token_set(harness, setup.connection_id)

    def recorded() -> tuple[object, ...]:
        row = harness.su.execute(
            "SELECT oauth_app_id, status FROM m05_tools.connections WHERE id = %s",
            (to_uuid(setup.connection_id, "conn"),),
        ).fetchone()
        assert row is not None
        return tuple(row)

    # The earlier flow, through the first app, is refused, though the provider answers it.
    refused = await harness.oauth_callback(early, code="code-early")
    assert (refused.error_code, refused.credential) == ("connection.oauth_state_invalid", None)
    assert await _token_set(harness, setup.connection_id) == before
    assert recorded() == (None, "untested")
    harness.tokens.answer = token_answer(
        200, json.dumps({"access_token": "ya29.second-app", "expires_in": 600}).encode()
    )
    assert (await harness.oauth_callback(late, code="code-late")).error_code is None
    assert harness.tokens.requests[-1].form["client_id"] == "client-second.apps.example"
    assert recorded() == (to_uuid(second.id, "oapp"), "ok")
    assert (await _token_set(harness, setup.connection_id))["access_token"] == "ya29.second-app"
    assert first_app != second.id
    # And once done, no older flow of the connection stores anything either.
    again = await harness.oauth_start(admin, setup.connection_id)
    newest = await harness.oauth_start(admin, setup.connection_id)
    assert (await harness.oauth_callback(newest)).error_code is None
    assert (await harness.oauth_callback(again)).error_code == "connection.oauth_state_invalid"


async def test_token_store_and_connection_record_commit_together(
    harness: RealConnectionsHarness,
) -> None:
    """If the token store fails, the connection's record of the consent is not written either:
    one transaction, not a write and a compensation."""
    admin = await _admin(harness)
    setup = await harness.create_oauth_connection(admin)
    state = await harness.oauth_start(admin, setup.connection_id)
    original = harness.vault.replace_secret_value
    seen: list[bool] = []

    async def failing(ctx, secret_id, value):  # type: ignore[no-untyped-def]
        # The connection row is already updated on this transaction: prove it, then fail.
        seen.append(True)
        raise ApiError("vault.unavailable", status=503)

    harness.vault.replace_secret_value = failing  # type: ignore[method-assign]
    try:
        assert (await harness.oauth_callback(state)).error_code == "vault.unavailable"
    finally:
        harness.vault.replace_secret_value = original  # type: ignore[method-assign]
    assert seen == [True]
    row = harness.su.execute(
        "SELECT oauth_app_id, status, oauth_token_expires_at FROM m05_tools.connections "
        "WHERE id = %s",
        (to_uuid(setup.connection_id, "conn"),),
    ).fetchone()
    assert row is not None and tuple(row) == (None, "untested", None)
    assert await harness.events("t1", "tools.connection.updated") == []


# ---------------------------------------------------------------- the refresh (R6)


async def test_oauth_refresh_runs_as_job_credential(harness: RealConnectionsHarness) -> None:
    """A session, key or run is refused; the refresh worker takes the job, runs it under a
    credential bound to that one connection, stores the new token set, and finishes the job."""
    connection_id = await _consented(harness)
    for kind in ("session", "api_key", "run"):
        other = await harness.context("t1", kind, "admin")  # type: ignore[arg-type]
        assert await _code(harness.connections.refresh_access_token(other, connection_id)) in (
            "auth.credential_kind_not_accepted",
            "auth.forbidden",
        ), kind
    await harness.set_token_expiry(connection_id, timedelta(minutes=5))
    harness.tokens.answer = token_answer(
        200, json.dumps({"access_token": "ya29.second", "expires_in": 1800}).encode()
    )
    worker = OAuthRefreshWorker(harness.engine, harness.connections)
    assert await worker.drain() == 1
    refresh = harness.tokens.requests[-1]
    assert (refresh.mode, refresh.tenant_credential) == ("tenant", True)
    assert refresh.form["refresh_token"] == PLANTED_REFRESH
    # The provider sent no new refresh token: the old one is kept.
    assert await _token_set(harness, connection_id) == {
        "access_token": "ya29.second",
        "refresh_token": PLANTED_REFRESH,
    }
    [(_id, revoked, scope)] = _credential_rows(harness, "oauth_refresh")
    assert revoked is True  # the finish revoked it
    assert scope["connection_id"] == str(to_uuid(connection_id, "conn"))  # type: ignore[index]
    assert {
        r[0]
        for r in harness.su.execute(
            "SELECT state FROM oaf.jobs WHERE kind = 'oauth_refresh'"
        ).fetchall()
    } == {"done"}
    expires = harness.su.execute(
        "SELECT oauth_token_expires_at > now() + interval '20 minutes' FROM m05_tools.connections "
        "WHERE id = %s",
        (to_uuid(connection_id, "conn"),),
    ).fetchone()
    assert expires is not None and expires[0] is True


async def test_consent_completing_during_a_refresh_survives_it(
    harness: RealConnectionsHarness,
) -> None:
    """Follow-up to oaf-api#474: a refresh reads the token set and app, then calls the provider.
    A new consent, through another app, completes while that call is in flight. The refresh then
    finds the connection's token set, app or consent changed under its row lock and writes
    nothing: the new consent's tokens and app survive, and nothing is marked."""
    from oaf_api.m05_tools.types import CreateOAuthAppRequest

    admin = await _admin(harness)
    connection_id = await _consented(harness)
    second = await harness.oauth.create_app(
        admin,
        CreateOAuthAppRequest(
            provider="google",
            client_id="client-mid-flight.apps.example",
            client_secret="planted-client-secret-mid-0123",
        ),
    )
    state = await harness.oauth_start(admin, connection_id)  # through the second app
    original = harness.tokens.refresh

    async def consent_meanwhile(ctx, token_url, form):  # type: ignore[no-untyped-def]
        harness.tokens.answer = token_answer(
            200,
            json.dumps(
                {"access_token": "ya29.new-consent", "refresh_token": "1//new", "expires_in": 3600}
            ).encode(),
        )
        assert (await harness.oauth_callback(state, code="code-new")).error_code is None
        harness.tokens.answer = token_answer(
            200, json.dumps({"access_token": "ya29.stale-refresh", "expires_in": 3600}).encode()
        )
        return await original(ctx, token_url, form)

    harness.tokens.refresh = consent_meanwhile  # type: ignore[method-assign]
    job = await harness.job_context("t1")
    await harness.connections.refresh_access_token(job, connection_id)
    assert await _token_set(harness, connection_id) == {
        "access_token": "ya29.new-consent",
        "refresh_token": "1//new",
    }
    row = harness.su.execute(
        "SELECT oauth_app_id, status FROM m05_tools.connections WHERE id = %s",
        (to_uuid(connection_id, "conn"),),
    ).fetchone()
    assert row is not None and tuple(row) == (to_uuid(second.id, "oapp"), "ok")
    assert await harness.events("t1", "tools.connection.needs_attention") == []
    # The control: with nothing changed meanwhile, the same refresh is stored.
    harness.tokens.refresh = original  # type: ignore[method-assign]
    await harness.connections.refresh_access_token(job, connection_id)
    assert (await _token_set(harness, connection_id))["access_token"] == "ya29.stale-refresh"


async def test_two_refreshes_of_one_token_set_store_only_the_first(
    harness: RealConnectionsHarness,
) -> None:
    """Round 1 on oaf-api#477: two refreshes read the same token set. The second, meanwhile, stores
    first; the first then finds the set's version moved under the row lock and writes nothing, so
    the rotated tokens are never overwritten with ones refreshed from the set before them."""
    connection_id = await _consented(harness)
    job = await harness.job_context("t1")
    original = harness.tokens.refresh
    inner_done: list[bool] = []

    async def overtaken(ctx, token_url, form):  # type: ignore[no-untyped-def]
        harness.tokens.refresh = original  # type: ignore[method-assign]
        harness.tokens.answer = token_answer(
            200,
            json.dumps(
                {"access_token": "ya29.rotated", "refresh_token": "1//rotated", "expires_in": 3600}
            ).encode(),
        )
        await harness.connections.refresh_access_token(job, connection_id)
        inner_done.append(True)
        harness.tokens.answer = token_answer(
            200, json.dumps({"access_token": "ya29.overtaken", "expires_in": 3600}).encode()
        )
        return await original(ctx, token_url, form)

    harness.tokens.refresh = overtaken  # type: ignore[method-assign]
    await harness.connections.refresh_access_token(job, connection_id)
    assert inner_done == [True]
    assert await _token_set(harness, connection_id) == {
        "access_token": "ya29.rotated",
        "refresh_token": "1//rotated",
    }


async def test_a_consent_arriving_as_a_refusal_is_recorded_is_not_marked(
    harness: RealConnectionsHarness,
) -> None:
    """Round 1 on oaf-api#477: the provider refuses the old token set, and a new consent arrives at
    the moment the refusal is being recorded. The check and the ``needs_attention`` write are one
    transaction under the row lock, so the consent lands either before it (and nothing is marked)
    or after it (and its own ``ok`` stands): the new consent's tokens are never left marked."""
    import asyncio
    import contextvars

    admin = await _admin(harness)
    connection_id = await _consented(harness)
    state = await harness.oauth_start(admin, connection_id)
    harness.tokens.answer = token_answer(400, b'{"error":"invalid_grant"}')
    pending: list[asyncio.Task[object]] = []

    async def consent() -> object:
        harness.tokens.answer = token_answer(
            200,
            json.dumps(
                {"access_token": "ya29.fresh", "refresh_token": "1//fresh", "expires_in": 3600}
            ).encode(),
        )
        return await harness.oauth_callback(state, code="code-fresh")

    report = harness.connections.report_needs_attention
    mark = harness.connections._mark_needs_attention

    async def consent_first(ctx, cid, reason):  # type: ignore[no-untyped-def]
        await consent()
        return await report(ctx, cid, reason)

    async def consent_alongside(conn, ctx, row, reason):  # type: ignore[no-untyped-def]
        # A separate request: its own context, with nothing of this transaction's bound to it.
        task = asyncio.get_running_loop().create_task(consent(), context=contextvars.Context())
        pending.append(task)
        try:
            await asyncio.wait_for(asyncio.shield(task), timeout=2)
        except TimeoutError:
            pass  # held by this transaction's row lock, as it must be
        return await mark(conn, ctx, row, reason)

    harness.connections.report_needs_attention = consent_first  # type: ignore[method-assign]
    harness.connections._mark_needs_attention = consent_alongside  # type: ignore[method-assign]
    try:
        await harness.connections.refresh_access_token(
            await harness.job_context("t1"), connection_id
        )
        for task in pending:
            await asyncio.wait_for(task, timeout=30)
    finally:
        harness.connections.report_needs_attention = report  # type: ignore[method-assign]
        harness.connections._mark_needs_attention = mark  # type: ignore[method-assign]
    status = harness.su.execute(
        "SELECT status FROM m05_tools.connections WHERE id = %s",
        (to_uuid(connection_id, "conn"),),
    ).fetchone()
    assert status is not None and status[0] == "ok"
    assert (await _token_set(harness, connection_id))["access_token"] == "ya29.fresh"


async def test_refresh_job_credential_reaches_only_its_connection(
    harness: RealConnectionsHarness,
) -> None:
    """The refresh dequeue's credential, taken by hand: its connection and that connection's two
    secrets, never another connection or another secret of the tenant."""
    admin = await _admin(harness)
    first = await _consented(harness)
    second = await _consented(harness)
    other = await harness.connections.create(admin, github_request("acme/site", TOKEN))
    await harness.set_token_expiry(first, timedelta(minutes=1))
    assert await harness.enqueue_due_refreshes() == [first]
    seen: dict[str, str | None] = {}
    original = harness.connections.refresh_access_token

    async def probing(ctx, connection_id):  # type: ignore[no-untyped-def]
        def secret_of(cid: str) -> str:
            row = harness.su.execute(
                "SELECT secret_id FROM m05_tools.connections WHERE id = %s",
                (to_uuid(cid, "conn"),),
            ).fetchone()
            return from_uuid(row[0], "sec")

        seen["own get"] = await _code(harness.connections.get_connection(ctx, first))
        seen["second get"] = await _code(harness.connections.get_connection(ctx, second))
        seen["own token"] = await harness.secret_access(ctx, secret_of(first), "use")
        seen["second token"] = await harness.secret_access(ctx, secret_of(second), "use")
        seen["github token"] = await harness.secret_access(ctx, secret_of(other.id), "use")
        await original(ctx, connection_id)

    harness.connections.refresh_access_token = probing  # type: ignore[method-assign]
    assert await OAuthRefreshWorker(harness.engine, harness.connections).run_once() is True
    assert seen == {
        "own get": None,
        "second get": "auth.forbidden",
        "own token": None,
        "second token": "auth.forbidden",
        "github token": "auth.forbidden",
    }


async def test_refresh_dequeue_is_the_api_logins_alone(harness: RealConnectionsHarness) -> None:
    """The dequeue mints a credential, so no other login may call it: the worker's is refused
    (no ``EXECUTE``), and the API's is the control."""
    connection_id = await _consented(harness)
    await harness.set_token_expiry(connection_id, timedelta(minutes=1))
    await harness.enqueue_due_refreshes()
    from oaf_kernel.db import create_engine, no_tenant_transaction

    worker = create_engine(harness.install.url("oaf_worker", harness.database))
    try:
        with pytest.raises(Exception, match="permission denied"):
            async with no_tenant_transaction(worker) as conn:
                await conn.execute(text("SELECT * FROM oaf.dequeue_oauth_refresh_job()"))
    finally:
        await worker.dispose()
    assert await OAuthRefreshWorker(harness.engine, harness.connections).run_once() is True


async def test_due_oauth_refreshes_enqueue_one_job_per_expiring_connection(
    harness: RealConnectionsHarness,
) -> None:
    """Within 10 minutes and consented: one job each, and a second scan adds none. A connection
    waiting for a person, or with no consent, gets none."""
    admin = await _admin(harness)
    soon = await _consented(harness)
    edge = await _consented(harness)
    later = await _consented(harness)
    waiting = await _consented(harness)
    unconsented = (await harness.create_oauth_connection(admin)).connection_id
    await harness.set_token_expiry(soon, timedelta(minutes=5))
    await harness.set_token_expiry(edge, timedelta(minutes=9, seconds=50))
    await harness.set_token_expiry(later, timedelta(minutes=30))
    await harness.set_token_expiry(waiting, timedelta(minutes=1))
    harness.su.execute(
        "UPDATE m05_tools.connections SET status = 'needs_attention' WHERE id = %s",
        (to_uuid(waiting, "conn"),),
    )
    harness.su.execute(
        "UPDATE m05_tools.connections SET oauth_token_expires_at = now() WHERE id = %s",
        (to_uuid(unconsented, "conn"),),
    )
    assert await harness.enqueue_due_refreshes() == sorted([soon, edge])
    assert await harness.enqueue_due_refreshes() == []
    rows = harness.su.execute(
        "SELECT count(*) FROM oaf.jobs WHERE kind = 'oauth_refresh' AND state = 'queued'"
    ).fetchone()
    assert rows is not None and rows[0] == 2


async def test_platform_oauth_app_not_available_in_phase_3(
    harness: RealConnectionsHarness,
) -> None:
    """``platform`` and a per-buyer app id answer ``oauth_app.not_found``, as does a tenant with no
    app of the kind's provider; ``tenant`` with one is the control. A kind that is not OAuth is
    ``connection.not_oauth``."""
    admin = await _admin(harness)
    setup = await harness.create_oauth_connection(admin)

    def start(conn: str, app: str):  # type: ignore[no-untyped-def]
        return harness.oauth.start(
            admin, conn, StartConnectionOAuthRequest(oauth_app=app, redirect_after=UI_ORIGIN)
        )

    assert await _code(start(setup.connection_id, "platform")) == "oauth_app.not_found"
    assert await _code(start(setup.connection_id, "oapp_" + "0" * 32)) == "oauth_app.not_found"
    github = await harness.connections.create(
        admin, CreateConnectionRequest(name="Code", kind="github_oauth")
    )
    assert await _code(start(github.id, "tenant")) == "oauth_app.not_found"  # no GitHub app
    key = await harness.connections.create(admin, github_request("acme/site", TOKEN))
    assert await _code(start(key.id, "tenant")) == "connection.not_oauth"
    assert await _code(start(setup.connection_id, "tenant")) is None


async def test_redirect_after_must_be_on_a_ui_origin(harness: RealConnectionsHarness) -> None:
    admin = await _admin(harness)
    setup = await harness.create_oauth_connection(admin)
    for bad in ("https://evil.example/x", "//evil.example", "javascript:alert(1)", "/relative"):
        refused = harness.oauth.start(
            admin,
            setup.connection_id,
            StartConnectionOAuthRequest(oauth_app="tenant", redirect_after=bad),
        )
        assert await _code(refused) == "request.validation", bad
    assert await harness.oauth_start(admin, setup.connection_id)


async def test_refresh_failure_marks_needs_attention(harness: RealConnectionsHarness) -> None:
    """A provider that refuses the refresh token marks the connection ``needs_attention``
    (``refresh_failed``) once, however many refreshes fail on it; an unreachable provider is a
    retry and marks nothing until the job's last attempt."""
    connection_id = await _consented(harness)
    harness.tokens.raises = ApiError("egress.unreachable", status=502)
    job = await harness.job_context("t1")
    assert await _code(harness.connections.refresh_access_token(job, connection_id)) == (
        "platform.unavailable"
    )
    assert await harness.events("t1", "tools.connection.needs_attention") == []
    harness.tokens.raises = None
    harness.tokens.answer = token_answer(400, b'{"error":"invalid_grant"}')
    await harness.connections.refresh_access_token(job, connection_id)
    await harness.connections.refresh_access_token(job, connection_id)
    events = await harness.events("t1", "tools.connection.needs_attention")
    assert events == [{"connection_id": connection_id, "reason_code": "refresh_failed"}]
    status = harness.su.execute(
        "SELECT status FROM m05_tools.connections WHERE id = %s",
        (to_uuid(connection_id, "conn"),),
    ).fetchone()
    assert status is not None and status[0] == "needs_attention"
    # A connection waiting for a person is not scanned again.
    await harness.set_token_expiry(connection_id, timedelta(minutes=1))
    assert await harness.enqueue_due_refreshes() == []


async def test_refresh_worker_marks_needs_attention_on_the_last_attempt(
    harness: RealConnectionsHarness,
) -> None:
    connection_id = await _consented(harness)
    await harness.set_token_expiry(connection_id, timedelta(minutes=1))
    await harness.enqueue_due_refreshes()
    harness.su.execute("UPDATE oaf.jobs SET attempts = 9 WHERE kind = 'oauth_refresh'")
    harness.tokens.raises = ApiError("egress.unreachable", status=502)
    assert await OAuthRefreshWorker(harness.engine, harness.connections).run_once() is True
    states = harness.su.execute(
        "SELECT state FROM oaf.jobs WHERE kind = 'oauth_refresh'"
    ).fetchall()
    assert [s[0] for s in states] == ["cancelled"]
    assert await harness.events("t1", "tools.connection.needs_attention") == [
        {"connection_id": connection_id, "reason_code": "refresh_failed"}
    ]


async def test_oauth_app_audit_names_the_app_as_its_target(
    harness: RealConnectionsHarness,
) -> None:
    """Review round 1: create and delete are each audited with target kind ``oauth_app`` and the
    app's id as the target."""
    from oaf_api.m05_tools.types import CreateOAuthAppRequest

    admin = await _admin(harness)
    app = await harness.oauth.create_app(
        admin,
        CreateOAuthAppRequest(provider="github", client_id="cid", client_secret="planted-s-0123"),
    )
    await harness.oauth.delete_app(admin, app.id)
    rows = harness.su.execute(
        "SELECT action, target_kind, target_id FROM m13_observability.audit_entries "
        "WHERE action LIKE 'oauth_app.%%' ORDER BY at",
    ).fetchall()
    assert [tuple(r) for r in rows] == [
        ("oauth_app.create", "oauth_app", app.id),
        ("oauth_app.delete", "oauth_app", app.id),
    ]


async def test_oauth_apps_are_admin_only_and_never_answer_their_secret(
    harness: RealConnectionsHarness,
) -> None:
    from oaf_kernel.pagination import PageParams

    from oaf_api.m05_tools.types import CreateOAuthAppRequest

    admin = await _admin(harness)
    builder = await harness.context("t1", "session", "builder")
    body = CreateOAuthAppRequest(
        provider="github", client_id="cid", client_secret="planted-secret-xyz-0123"
    )
    assert await _code(harness.oauth.create_app(builder, body)) == "auth.forbidden"
    assert await _code(harness.oauth.list_apps(builder, PageParams())) == "auth.forbidden"
    unknown = body.model_copy(update={"provider": "dropbox"})
    assert await _code(harness.oauth.create_app(admin, unknown)) == "oauth_app.provider_unknown"
    app = await harness.oauth.create_app(admin, body)
    listed = await harness.oauth.list_apps(admin, PageParams())
    assert [a.id for a in listed.items] == [app.id]
    assert "planted-secret" not in listed.model_dump_json()
    assert "planted-secret" not in json.dumps(harness.all_audit_rows(admin.tenant_id))
    other = await _admin(harness, "t2")
    assert await _code(harness.oauth.delete_app(other, app.id)) == "oauth_app.not_found"
    await harness.oauth.delete_app(admin, app.id)
    assert (await harness.oauth.list_apps(admin, PageParams())).items == []


async def test_job_credential_reads_oauth_apps_not_oauth_flows(
    harness: RealConnectionsHarness,
) -> None:
    """C5: the API login under a job reads ``oauth_apps`` and is refused ``oauth_flows``."""
    await harness.db("job", "SELECT count(*) FROM m05_tools.oauth_apps")
    with pytest.raises(DbRefused):
        await harness.db("job", "SELECT count(*) FROM m05_tools.oauth_flows")


# ------------------------------------------------------------ through oaf-runner (kernel #188)


async def test_token_requests_go_through_the_runner_exchange_and_oauth_route_kind(
    harness: RealConnectionsHarness,
) -> None:
    """The production ``RunnerTokenEndpoint`` over the kernel's in-memory ``oaf-runner``: the code
    exchange is ``oauth_exchange`` with no credential and the flow's id (audited by the runner),
    the refresh ``proxy_fetch`` route kind ``oauth`` under the job; both POST the form, and no
    secret is in a header."""
    connection_id = await _consented(harness)
    [exchange] = harness.tokens.runner.sent
    assert exchange.tenant is None and exchange.method == "POST"
    assert exchange.injected == {}
    assert exchange.headers["content-type"] == "application/x-www-form-urlencoded"
    assert len(harness.tokens.runner.audited) == 1
    assert harness.tokens.runner.audited[0].startswith("oflow_")
    form = parse_qs(exchange.body.decode())
    assert form["grant_type"] == ["authorization_code"] and "client_secret" in form
    await harness.set_token_expiry(connection_id, timedelta(minutes=1))
    assert await OAuthRefreshWorker(harness.engine, harness.connections).drain() == 1
    refresh = harness.tokens.runner.sent[-1]
    assert refresh.tenant is not None and refresh.method == "POST" and refresh.injected == {}
    assert parse_qs(refresh.body.decode())["grant_type"] == ["refresh_token"]


async def test_the_code_exchange_never_forwards_a_credential(
    harness: RealConnectionsHarness,
) -> None:
    """``oauth_exchange`` takes no credential (R28): the adapter refuses to send one with a
    credential bound, before the runner is reached; the refresh, the control, needs the job's."""
    from oaf_kernel.db import bind_credential
    from pydantic import SecretStr

    job = await harness.job_context("t1")
    form = {"grant_type": SecretStr("authorization_code"), "code": SecretStr("c")}
    with bind_credential(job):
        refused = harness.tokens.adapter.exchange(
            "oflow_" + "0" * 32, PROVIDERS["google"].token_url, form
        )
        assert await _code(refused) == "platform.internal"
    assert harness.tokens.runner.sent == []
    harness.tokens.runner.serve(PROVIDERS["google"].token_url, body=b"{}")
    answer = await harness.tokens.adapter.refresh(job, PROVIDERS["google"].token_url, form)
    assert answer.status == 200 and len(harness.tokens.runner.sent) == 1


async def test_a_consented_oauth_connection_routes_through_its_template(
    harness: RealConnectionsHarness,
) -> None:
    """After the consent, a run bound to the connection gets the kind's route: the token set's
    handle (never a value), the host the consent's tokens may go to, and the exact entries with
    ``{id}`` as whole segments (oaf-kernel#188)."""
    connection_id = await _consented(harness)
    run = await harness.run_context("t1", [connection_id])
    [spec] = await harness.connections.route_specs(run, [connection_id])
    assert spec.route == f"{connection_id}.gmail_api"
    assert spec.base_url == "https://gmail.googleapis.com" and spec.secret_field == "access_token"
    assert spec.secret_id.startswith("sec_") and PLANTED_ACCESS not in spec.model_dump_json()
    assert any(e.path == "/gmail/v1/users/me/messages/{id}" for e in spec.allowed)


# ----------------------------------------------- connected, for a form (OpenAgenticFramework#667)


async def test_a_kind_is_connected_only_for_a_user_who_may_use_a_set_up_connection_of_it(
    harness: RealConnectionsHarness,
) -> None:
    """``user_connected``: a Gmail connection made and not signed in to is not connected; signed
    in, it is, for the users who may use it, of that kind and in that workspace alone; one that
    needs attention is not. Decided for the user named, whoever asks."""
    admin = await _admin(harness)
    ana = await harness.context("t1", "session", "builder")
    asked = harness.connections.user_connected

    assert await asked(ana, ana.actor.id, "gmail") is False
    setup = await harness.create_oauth_connection(ana)
    state = await harness.oauth_start(ana, setup.connection_id)
    assert await asked(ana, ana.actor.id, "gmail") is False  # started, never finished
    assert (await harness.oauth_callback(state)).error_code is None
    assert await asked(ana, ana.actor.id, "gmail") is True

    # The user named decides it, not the one asking; reading is not using.
    bob = await harness.context("t1", "session", "builder")
    assert await asked(admin, bob.actor.id, "gmail") is False
    assert await asked(bob, ana.actor.id, "gmail") is True
    await harness.deny_use(setup.connection_id, bob)
    assert await asked(admin, bob.actor.id, "gmail") is False
    await harness.allow_use(setup.connection_id, bob)
    assert await asked(admin, bob.actor.id, "gmail") is True

    # Of that kind, in that workspace, and a kind nobody ships is never connected.
    assert await asked(ana, ana.actor.id, "google_calendar") is False
    assert await asked(ana, ana.actor.id, "no_such_kind") is False
    other = await harness.context("t2", "session", "builder")
    assert await asked(other, ana.actor.id, "gmail") is False

    # Needs attention is not connected.
    harness.su.execute(
        "UPDATE m05_tools.connections SET status = 'needs_attention' WHERE id = %s",
        (to_uuid(setup.connection_id, "conn"),),
    )
    assert await asked(ana, ana.actor.id, "gmail") is False

    # A key kind is connected as soon as its key is stored.
    assert await asked(ana, ana.actor.id, "github_token") is False
    await harness.create_github_connection(ana, "acme/website", TOKEN)
    assert await asked(ana, ana.actor.id, "github_token") is True

    # A run never asks.
    run = await harness.run_context("t1", [setup.connection_id])
    with pytest.raises(ApiError) as refused:
        await asked(run, ana.actor.id, "github_token")
    assert refused.value.code == "auth.credential_kind_not_accepted"
