# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Redirect sign-in against recorded provider responses (oaf-api#130, M01 section 3).

Two layers, both driven by ``tests/m01/oidc_idp.py``'s local identity provider, which replays the
recorded discovery, token and JWKS responses under ``fixtures/oidc/``:

* **The whole login, on a real database** (the ``harness`` fixture): ``startRedirectLogin`` through
  ``oaf-auth``'s routes, the provider's consent, ``handleProviderCallback``, and ``completeLogin``
  ending in a session for the user the matching ``login_methods`` row names. The client secret is
  seeded directly into the vault reader (``SeededSecrets``); ``configureSignInProvider`` and its M3
  write are oaf-api#226's and are not under test here. These skip without
  ``OAF_TEST_DATABASE_URL`` and fail under ``CI=true``.
* **The protocol alone** (no database): discovery, the code exchange and ID-token validation in
  ``OidcClient``, and ``ProviderFetch``'s refusals, so the checks that decide a login are also
  exercised where no database is available.
"""

import base64
import hashlib
import json
import secrets
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.errors import ApiError
from pydantic import SecretStr

from oaf_api.auth_app import create_auth_app
from oaf_api.m01_identity import oidc
from oaf_api.m01_identity.oidc import (
    GOOGLE_ISSUER,
    MICROSOFT_CONSUMER_TENANT,
    Discovery,
    Identity,
    OidcClient,
    ProviderConfig,
    ProviderFetch,
    RedirectLogins,
    code_challenge,
)
from oaf_api.settings import Settings
from tests.m01.harness import UI_ORIGIN, RealM01Harness
from tests.m01.oidc_idp import FIXTURES, PUBLIC_ADDRESS, LocalIdP

# Made up for this run. Asserted absent from every log record the login writes.
CLIENT_SECRET = f"fixture-client-secret-{secrets.token_hex(8)}"
HANDLE = str(uuid.uuid4())
API = "https://api.example.com"


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class SeededSecrets:
    """M3's ``read_installation_secret`` as ``oaf-auth`` reaches it, holding one seeded secret."""

    def __init__(self) -> None:
        self.reads: list[str] = []

    async def read_installation_secret(self, secret_id: str) -> SecretValue:
        self.reads.append(secret_id)
        if secret_id != HANDLE:
            raise ApiError("vault.secret_not_found", status=404)
        return SecretValue(kind="api_key", fields={"api_key": SecretStr(CLIENT_SECRET)})


def _issuer(idp: LocalIdP) -> str:
    return idp.configured_issuer


def _configure(harness: RealM01Harness, idp: LocalIdP) -> None:
    """The provider as A134 records it: client id, the secret's handle, and the issuer for oidc
    and Microsoft (whose issuer names its tenant)."""
    entry: dict[str, str] = {"client_id": idp.client_id, "secret_handle": HANDLE}
    if idp.provider != "google":
        entry["issuer"] = idp.configured_issuer
    harness.su.execute(
        "UPDATE m01_identity.installation_auth_settings "
        "SET sign_in_providers = sign_in_providers || jsonb_build_object(%s::text, %s::jsonb)",
        (idp.provider, json.dumps(entry)),
    )


def _token_issuer(idp: LocalIdP) -> str:
    """The issuer a login method is linked under: Google's canonical one, a Microsoft token's own
    tenant issuer, or the generic provider's."""
    if idp.provider == "google":
        return GOOGLE_ISSUER
    return str(idp.claims["iss"]) if idp.provider == "microsoft" else idp.issuer


def _link(harness: RealM01Harness, email: str, idp: LocalIdP) -> uuid.UUID:
    user = harness._user_uuid(email)
    assert user is not None
    harness.su.execute(
        "INSERT INTO m01_identity.login_methods (user_id, provider, issuer, subject) "
        "VALUES (%s, %s, %s, %s)",
        (user, idp.provider, _token_issuer(idp), idp.claims["sub"]),
    )
    return user


@asynccontextmanager
async def _app(harness: RealM01Harness, idp: LocalIdP) -> AsyncIterator[httpx.AsyncClient]:
    logins = RedirectLogins(
        harness.auth_engine,
        harness.origins,
        SeededSecrets(),
        OidcClient(ProviderFetch(transport=idp.transport, resolve=idp.resolve)),
    )
    app = create_auth_app(
        Settings(allowed_origins=[UI_ORIGIN]),
        sessions=harness.sessions,
        accounts=harness.accounts,
        redirect_logins=logins,
    )
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url=API
        ) as client:
            yield client
    finally:
        await logins.aclose()


async def _start(client: httpx.AsyncClient, provider: str, verifier: str) -> str:
    started = await client.post(
        "/v1/auth/login/start", json={"provider": provider, "verifier_hash": sha256(verifier)}
    )
    assert started.status_code == 200, started.text
    return str(started.json()["redirect_url"])


async def _callback(
    client: httpx.AsyncClient, provider: str, params: dict[str, str]
) -> httpx.Response:
    return await client.get(f"/v1/auth/callback/{provider}", params=params)


async def _complete(client: httpx.AsyncClient, code: str, verifier: str) -> httpx.Response:
    return await client.post(
        "/v1/auth/login/complete",
        json={"code": code, "verifier": verifier},
        headers={"Origin": UI_ORIGIN, "X-OAF-Auth": "1"},
    )


def _handoff(response: httpx.Response) -> str:
    assert response.status_code == 302, response.text
    location = response.headers["location"]
    prefix = f"{UI_ORIGIN}/auth/callback#code="
    assert location.startswith(prefix), location
    return location[len(prefix) :]


def _sessions(harness: RealM01Harness, user: uuid.UUID) -> list[str]:
    rows = harness.su.execute(
        "SELECT auth_method FROM oaf.credentials WHERE subject_id = %s AND kind = 'session'",
        (user,),
    ).fetchall()
    return [str(row[0]) for row in rows]


def _handoffs(harness: RealM01Harness) -> int:
    row = harness.su.execute(
        "SELECT count(*) FROM m01_identity.login_attempts WHERE handoff_code_hash IS NOT NULL"
    ).fetchone()
    assert row is not None
    return int(row[0])


async def _redirect_login(harness: RealM01Harness, provider: str) -> None:
    """A whole redirect login for ``provider``, ending in ``completeLogin``'s session."""
    idp = LocalIdP(provider, client_secret=CLIENT_SECRET)
    await harness.member("ana@example.com", "A", "viewer")
    _configure(harness, idp)
    user = _link(harness, "ana@example.com", idp)
    verifier = secrets.token_urlsafe(32)
    async with _app(harness, idp) as client:
        redirect_url = await _start(client, provider, verifier)
        grant = idp.consent(redirect_url)
        assert grant.redirect_uri == f"{API}/v1/auth/callback/{provider}"
        back = await _callback(client, provider, {"code": grant.code, "state": grant.state})
        assert "set-cookie" not in back.headers
        done = await _complete(client, _handoff(back), verifier)
    assert done.status_code == 200, done.text
    assert done.json()["access_token"]
    assert "set-cookie" in done.headers  # completeLogin, the UI's POST, is what sets it
    # One session, for the user the login_methods row names, recording how they signed in.
    assert _sessions(harness, user) == [provider]
    assert grant.redeemed


# --- the done-when tests, on a real database ----------------------------------------------------


async def test_google_callback_completes_login(harness: RealM01Harness) -> None:
    await _redirect_login(harness, "google")


async def test_microsoft_callback_completes_login(harness: RealM01Harness) -> None:
    await _redirect_login(harness, "microsoft")


async def test_generic_oidc_callback_completes_login(harness: RealM01Harness) -> None:
    await _redirect_login(harness, "oidc")


async def test_provider_callback_sets_no_cookie(harness: RealM01Harness) -> None:
    """Neither the start nor the callback sets a cookie, on success or refusal; the callback's
    redirect is not cached and sends no referrer."""
    idp = LocalIdP("google", client_secret=CLIENT_SECRET)
    await harness.member("ana@example.com", "A", "viewer")
    _configure(harness, idp)
    _link(harness, "ana@example.com", idp)
    async with _app(harness, idp) as client:
        started = await client.post(
            "/v1/auth/login/start",
            json={"provider": "google", "verifier_hash": sha256("v-1")},
        )
        grant = idp.consent(started.json()["redirect_url"])
        back = await _callback(client, "google", {"code": grant.code, "state": grant.state})
        refused = await _callback(client, "google", {"code": "x", "state": "unknown"})
    assert back.status_code == 302
    assert refused.status_code == 502
    for response in (started, back, refused):
        assert "set-cookie" not in response.headers
    assert back.headers["cache-control"] == "no-store"
    assert back.headers["referrer-policy"] == "no-referrer"


async def _refused_at_callback(harness: RealM01Harness, idp: LocalIdP) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    _configure(harness, idp)
    _link(harness, "ana@example.com", idp)
    async with _app(harness, idp) as client:
        grant = idp.consent(await _start(client, idp.provider, "v-1"))
        back = await _callback(client, idp.provider, {"code": grant.code, "state": grant.state})
    assert back.status_code == 502
    assert back.json()["error"]["code"] == "auth.provider_error"
    assert "set-cookie" not in back.headers
    assert _handoffs(harness) == 0  # nothing to complete a login with


async def test_id_token_signed_with_a_key_not_in_the_recorded_jwks_is_refused(
    harness: RealM01Harness,
) -> None:
    idp = LocalIdP("google", client_secret=CLIENT_SECRET)
    idp.sign_with = "stranger"
    await _refused_at_callback(harness, idp)


async def test_id_token_with_a_wrong_aud_is_refused(harness: RealM01Harness) -> None:
    idp = LocalIdP("microsoft", client_secret=CLIENT_SECRET)
    idp.claims["aud"] = "00000000-0000-4000-8000-0000000000dd"
    await _refused_at_callback(harness, idp)


async def test_id_token_with_a_wrong_nonce_is_refused(harness: RealM01Harness) -> None:
    idp = LocalIdP("oidc", client_secret=CLIENT_SECRET)
    idp.claims["nonce"] = secrets.token_urlsafe(32)
    await _refused_at_callback(harness, idp)


# --- the flow's other invariants ------------------------------------------------------------------


async def test_a_state_is_redeemed_once(harness: RealM01Harness) -> None:
    """A second callback with the same state and a **fresh, valid** code is refused by the claim,
    before the provider is asked: the provider would have honoured the new code."""
    idp = LocalIdP("google", client_secret=CLIENT_SECRET)
    await harness.member("ana@example.com", "A", "viewer")
    _configure(harness, idp)
    _link(harness, "ana@example.com", idp)
    async with _app(harness, idp) as client:
        redirect_url = await _start(client, "google", "v-1")
        grant, fresh = idp.consent(redirect_url), idp.consent(redirect_url)
        assert fresh.state == grant.state and fresh.code != grant.code
        first = await _callback(client, "google", {"code": grant.code, "state": grant.state})
        again = await _callback(client, "google", {"code": fresh.code, "state": fresh.state})
    assert first.status_code == 302
    assert again.status_code == 502
    assert not fresh.redeemed
    assert _handoffs(harness) == 1


async def test_a_state_for_one_provider_is_not_redeemed_at_another(
    harness: RealM01Harness,
) -> None:
    """Both providers configured, so only the claim's provider predicate can refuse; and the state
    is left unclaimed, so it still completes at the provider it was started for."""
    google = LocalIdP("google", client_secret=CLIENT_SECRET)
    await harness.member("ana@example.com", "A", "viewer")
    _configure(harness, google)
    _configure(harness, LocalIdP("oidc", client_secret=CLIENT_SECRET))
    _link(harness, "ana@example.com", google)
    async with _app(harness, google) as client:
        grant = google.consent(await _start(client, "google", "v-1"))
        params = {"code": grant.code, "state": grant.state}
        elsewhere = await _callback(client, "oidc", params)
        home = await _callback(client, "google", params)
    assert elsewhere.status_code == 502
    assert home.status_code == 302


async def test_an_attempt_older_than_ten_minutes_is_refused(harness: RealM01Harness) -> None:
    idp = LocalIdP("google", client_secret=CLIENT_SECRET)
    await harness.member("ana@example.com", "A", "viewer")
    _configure(harness, idp)
    _link(harness, "ana@example.com", idp)
    async with _app(harness, idp) as client:
        grant = idp.consent(await _start(client, "google", "v-1"))
        harness.su.execute(
            "UPDATE m01_identity.login_attempts SET created_at = now() - interval '601 seconds'"
        )
        back = await _callback(client, "google", {"code": grant.code, "state": grant.state})
    assert back.status_code == 502
    assert not grant.redeemed  # refused before the provider was asked


async def test_the_attempt_keeps_the_state_hash_and_the_callback_clears_its_secrets(
    harness: RealM01Harness,
) -> None:
    idp = LocalIdP("google", client_secret=CLIENT_SECRET)
    await harness.member("ana@example.com", "A", "viewer")
    _configure(harness, idp)
    _link(harness, "ana@example.com", idp)
    async with _app(harness, idp) as client:
        grant = idp.consent(await _start(client, "google", "v-1"))
        before = harness.su.execute(
            "SELECT state, verifier_hash, nonce, code_verifier FROM m01_identity.login_attempts"
        ).fetchall()
        await _callback(client, "google", {"code": grant.code, "state": grant.state})
    after = harness.su.execute(
        "SELECT nonce, code_verifier FROM m01_identity.login_attempts"
    ).fetchall()
    assert len(before) == 1
    state, verifier_hash, nonce, code_verifier = before[0]
    assert state == sha256(grant.state) != grant.state
    assert verifier_hash == sha256("v-1")
    assert nonce == grant.nonce and code_verifier
    assert after == [(None, None)]


async def test_an_unlinked_subject_gets_a_handoff_that_complete_login_refuses(
    harness: RealM01Harness,
) -> None:
    """No user is created and none is matched by email: the provider's address is never read.
    ``completeLogin`` answers the unknown-code answer, so the callback is not an account oracle."""
    idp = LocalIdP("google", client_secret=CLIENT_SECRET)
    await harness.member("ana@example.com", "A", "viewer")  # same email, no login method
    _configure(harness, idp)
    async with _app(harness, idp) as client:
        grant = idp.consent(await _start(client, "google", "v-1"))
        back = await _callback(client, "google", {"code": grant.code, "state": grant.state})
        done = await _complete(client, _handoff(back), "v-1")
    assert done.status_code == 400
    assert done.json()["error"]["code"] == "auth.handoff_invalid"
    user = harness._user_uuid("ana@example.com")
    assert user is not None and _sessions(harness, user) == []


async def test_start_refuses_an_unconfigured_provider(harness: RealM01Harness) -> None:
    idp = LocalIdP("microsoft", client_secret=CLIENT_SECRET)
    async with _app(harness, idp) as client:
        started = await client.post(
            "/v1/auth/login/start", json={"provider": "microsoft", "verifier_hash": sha256("v")}
        )
        malformed = await client.post(
            "/v1/auth/login/start", json={"provider": "google", "verifier_hash": "not-a-hash"}
        )
    assert started.status_code == 400
    assert started.json()["error"]["code"] == "auth.provider_not_configured"
    assert malformed.status_code == 400
    assert malformed.json()["error"]["code"] == "request.validation"
    assert idp.requests == []  # nothing was fetched for a provider that is not configured


async def test_the_provider_error_parameter_is_refused(harness: RealM01Harness) -> None:
    idp = LocalIdP("google", client_secret=CLIENT_SECRET)
    _configure(harness, idp)
    async with _app(harness, idp) as client:
        grant = idp.consent(await _start(client, "google", "v-1"))
        back = await _callback(client, "google", {"error": "access_denied", "state": grant.state})
    assert back.status_code == 502
    assert back.json()["error"]["code"] == "auth.provider_error"


async def test_nothing_secret_reaches_a_log_record(harness: RealM01Harness) -> None:
    idp = LocalIdP("google", client_secret=CLIENT_SECRET)
    await harness.member("ana@example.com", "A", "viewer")
    _configure(harness, idp)
    _link(harness, "ana@example.com", idp)
    async with _app(harness, idp) as client:
        redirect_url = await _start(client, "google", "v-1")
        grant = idp.consent(redirect_url)
        back = await _callback(client, "google", {"code": grant.code, "state": grant.state})
        handoff = _handoff(back)
    logs = harness.logs()
    token_request = next(r for r in idp.requests if r.method == "POST")
    verifier = parse_qs(token_request.content.decode())["code_verifier"][0]
    # The client secret also travels as the Basic credential (client_secret_basic, RFC 6749 2.3.1),
    # where the plain-text search above cannot see it: the header the provider received is decoded
    # back to the secret first, so the needle is the real encoding and not one this test made up.
    basic = token_request.headers["authorization"].removeprefix("Basic ")
    assert basic != token_request.headers["authorization"]
    assert base64.b64decode(basic).decode().endswith(f":{CLIENT_SECRET}")
    # Not the authorization code: it arrives in the callback's query string, so any access log in
    # front of the route records it (here the test's own client does). It is single use and
    # worthless without the PKCE verifier, which is asserted absent.
    for value in (CLIENT_SECRET, basic, handoff, verifier, grant.nonce):
        assert value not in logs
    # The control: a refusal does write a record from this module, and the capture sees it, so the
    # absence above is evidence about the records and not about a capture that sees nothing.
    # A code the provider refuses: the token request still carries the client secret, and the
    # provider's 400 is logged by ``ProviderFetch``.
    async with _app(harness, idp) as client:
        refused = idp.consent(await _start(client, "google", "v-2"))
        back = await _callback(client, "google", {"code": "not-a-code", "state": refused.state})
    assert back.status_code == 502
    logs = harness.logs()
    assert "oaf_api.m01_identity.oidc WARNING sign-in provider answered HTTP 400" in logs
    for value in (CLIENT_SECRET, basic, refused.nonce):
        assert value not in logs


# --- the protocol alone (no database) -------------------------------------------------------------


def _client(idp: LocalIdP) -> OidcClient:
    return OidcClient(ProviderFetch(transport=idp.transport, resolve=idp.resolve))


def _config(idp: LocalIdP) -> ProviderConfig:
    return ProviderConfig(
        kind=idp.provider,  # type: ignore[arg-type]
        client_id=idp.client_id,
        issuer=_issuer(idp),
        secret_handle=HANDLE,
    )


async def _round_trip(idp: LocalIdP) -> Identity:
    """Discovery, the authorization URL, consent, the exchange and validation; the identity."""
    client, config = _client(idp), _config(idp)
    try:
        discovery = await client.discover(config)
        nonce, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(64)
        url = client.authorization_url(
            discovery,
            config,
            redirect_uri=f"{API}/v1/auth/callback/{idp.provider}",
            state="s",
            nonce=nonce,
            challenge=code_challenge(verifier),
        )
        grant = idp.consent(url)
        id_token = await client.exchange(
            discovery,
            config,
            client_secret=CLIENT_SECRET,
            code=grant.code,
            redirect_uri=grant.redirect_uri,
            code_verifier=verifier,
        )
        return await client.validate(discovery, config, id_token, nonce=nonce)
    finally:
        await client.aclose()


async def _provider_error(step: Any) -> bool:
    try:
        await step
    except ApiError as exc:
        return exc.code == "auth.provider_error" and exc.status == 502
    return False


@pytest.mark.parametrize("provider", ["google", "microsoft", "oidc"])
async def test_client_round_trip_answers_the_recorded_subject(provider: str) -> None:
    idp = LocalIdP(provider, client_secret=CLIENT_SECRET)
    assert await _round_trip(idp) == Identity(_token_issuer(idp), idp.claims["sub"])


async def test_client_refuses_a_key_not_in_the_key_set() -> None:
    idp = LocalIdP("google", client_secret=CLIENT_SECRET)
    idp.sign_with = "stranger"
    assert await _provider_error(_round_trip(idp))


async def test_client_refuses_a_wrong_audience() -> None:
    idp = LocalIdP("oidc", client_secret=CLIENT_SECRET)
    idp.claims["aud"] = "another-client"
    assert await _provider_error(_round_trip(idp))


async def test_client_refuses_a_wrong_nonce() -> None:
    idp = LocalIdP("microsoft", client_secret=CLIENT_SECRET)
    idp.claims["nonce"] = "not-the-attempts-nonce"
    assert await _provider_error(_round_trip(idp))


async def test_client_refuses_an_expired_token() -> None:
    idp = LocalIdP("google", client_secret=CLIENT_SECRET)
    idp.claims["exp"] = 1_000_000_000
    assert await _provider_error(_round_trip(idp))


async def test_client_refuses_a_token_from_another_issuer() -> None:
    idp = LocalIdP("oidc", client_secret=CLIENT_SECRET)
    idp.claims["iss"] = "https://idp.example.org/realms/other"
    assert await _provider_error(_round_trip(idp))


async def test_client_refuses_a_microsoft_token_whose_issuer_is_not_its_tenant() -> None:
    idp = LocalIdP("microsoft", client_secret=CLIENT_SECRET)
    idp.claims["iss"] = (
        "https://login.microsoftonline.com/00000000-0000-4000-8000-0000000000ee/v2.0"
    )
    assert await _provider_error(_round_trip(idp))


async def test_client_refuses_several_audiences_without_this_client_as_azp() -> None:
    idp = LocalIdP("oidc", client_secret=CLIENT_SECRET)
    idp.claims["aud"] = [idp.client_id, "another-client"]
    idp.claims["azp"] = "another-client"
    assert await _provider_error(_round_trip(idp))


async def test_client_refuses_a_symmetric_key_even_when_the_key_set_publishes_one() -> None:
    """The key set itself publishes an HS256 key and the token is validly signed with it, so the
    asymmetric allowlist is the only check that can refuse it."""
    idp = LocalIdP("google", client_secret=CLIENT_SECRET)
    shared = secrets.token_bytes(32)
    k = base64.urlsafe_b64encode(shared).rstrip(b"=").decode()
    idp.jwks["keys"].append({"kty": "oct", "kid": "fixture-hmac", "alg": "HS256", "k": k})
    client, config = _client(idp), _config(idp)
    try:
        discovery = await client.discover(config)
        now = int(time.time())
        claims = {**idp.claims, "nonce": "n", "iat": now, "exp": now + 3600}
        forged = jwt.encode(claims, shared, algorithm="HS256", headers={"kid": "fixture-hmac"})
        assert await _provider_error(client.validate(discovery, config, forged, nonce="n"))
    finally:
        await client.aclose()


async def test_client_refuses_an_unsigned_token() -> None:
    idp = LocalIdP("google", client_secret=CLIENT_SECRET)
    client, config = _client(idp), _config(idp)
    try:
        discovery = await client.discover(config)
        now = int(time.time())
        claims = {**idp.claims, "nonce": "n", "iat": now, "exp": now + 3600}
        forged = jwt.encode(claims, None, algorithm="none", headers={"kid": "fixture-google-key-1"})
        assert await _provider_error(client.validate(discovery, config, forged, nonce="n"))
    finally:
        await client.aclose()


async def test_client_refuses_a_key_set_with_an_entry_that_is_not_an_object() -> None:
    idp = LocalIdP("google", client_secret=CLIENT_SECRET)
    idp.jwks["keys"].insert(0, "not-a-key")
    assert await _provider_error(_round_trip(idp))


async def test_discovery_refuses_a_document_naming_another_issuer() -> None:
    idp = LocalIdP("oidc", client_secret=CLIENT_SECRET)
    config = _config(idp)  # configured for realms/acme, which serves a document naming another
    idp.discovery["issuer"] = "https://idp.example.org/realms/other"
    client = _client(idp)
    try:
        assert await _provider_error(client.discover(config))
    finally:
        await client.aclose()


async def test_discovery_refuses_endpoints_that_are_not_https() -> None:
    idp = LocalIdP("oidc", client_secret=CLIENT_SECRET)
    idp.discovery["jwks_uri"] = "http://idp.example.org/realms/acme/certs"
    client = _client(idp)
    try:
        assert await _provider_error(client.discover(_config(idp)))
    finally:
        await client.aclose()


async def _fetch_refused(url: str, handler: Any = None, addresses: list[str] | None = None) -> bool:
    seen: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return handler(request) if handler else httpx.Response(200, json={})

    async def resolve(host: str) -> list[str]:
        return addresses if addresses is not None else [PUBLIC_ADDRESS]

    fetch = ProviderFetch(transport=httpx.MockTransport(answer), resolve=resolve)
    try:
        refused = await _provider_error(fetch.get_json(url))
    finally:
        await fetch.aclose()
    return refused and (handler is not None or not seen)


@pytest.mark.parametrize(
    "url",
    [
        "http://idp.example.org/.well-known/openid-configuration",
        "file:///etc/passwd",
        "https://user:pass@idp.example.org/x",
        "https://127.0.0.1/x",
        "https://[::1]/x",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.5/x",
        "https://[::ffff:192.168.1.1]/x",
    ],
)
async def test_fetch_refuses_a_url_that_is_not_https_to_a_public_host(url: str) -> None:
    assert await _fetch_refused(url)


@pytest.mark.parametrize(
    "addresses", [["10.1.2.3"], ["127.0.0.1"], [PUBLIC_ADDRESS, "192.168.0.10"], ["fd00::1"], []]
)
async def test_fetch_refuses_a_host_that_resolves_to_a_private_address(
    addresses: list[str],
) -> None:
    assert await _fetch_refused("https://idp.example.org/x", addresses=addresses)


async def test_fetch_does_not_follow_a_redirect() -> None:
    def redirect(request: httpx.Request) -> httpx.Response:
        if request.url.host == "idp.example.org":
            return httpx.Response(302, headers={"Location": "https://169.254.169.254/latest"})
        raise AssertionError("the redirect was followed")

    assert await _fetch_refused("https://idp.example.org/x", handler=redirect)


async def test_fetch_refuses_a_body_over_the_cap() -> None:
    def huge(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b'{"a": "' + b"x" * (2 * 1024 * 1024) + b'"}')

    assert await _fetch_refused("https://idp.example.org/x", handler=huge)


def test_the_recorded_fixtures_hold_no_secret_and_no_key_material() -> None:
    """The reviewer's check, made executable: no client secret, no private or public key
    material, and no token that was ever issued."""
    files = sorted(FIXTURES.rglob("*.json"))
    assert {f.parent.name for f in files} == {"google", "microsoft", "oidc"}
    for path in files:
        raw = path.read_text()
        assert 'client_secret"' not in raw.replace("client_secret_", "")
        assert "PRIVATE KEY" not in raw and "BEGIN" not in raw
        if path.name == "jwks.json":
            for key in json.loads(raw)["keys"]:
                assert not {"n", "e", "d", "x", "y", "p", "q", "k", "x5c"} & key.keys(), path
        if path.name == "token.json":
            answer = json.loads(raw)
            assert answer["id_token"] == "replaced-at-replay"
            for name in ("access_token", "refresh_token"):
                assert answer.get(name, "fixture-").startswith("fixture-"), path
        # A JWT is three base64url segments, the first beginning with '{"' encoded.
        assert "eyJ" not in raw, path


async def test_the_authorization_url_carries_state_nonce_and_an_s256_challenge() -> None:
    idp = LocalIdP("oidc", client_secret=CLIENT_SECRET)
    client = _client(idp)
    await client.aclose()
    discovery = Discovery(
        issuer=idp.issuer,
        authorization_endpoint=idp.discovery["authorization_endpoint"] + "?kc_idp_hint=x",
        token_endpoint=idp.discovery["token_endpoint"],
        jwks_uri=idp.discovery["jwks_uri"],
        token_auth_methods=("client_secret_post",),
    )
    url = client.authorization_url(
        discovery,
        _config(idp),
        redirect_uri=f"{API}/v1/auth/callback/oidc",
        state="the-state",
        nonce="the-nonce",
        challenge=code_challenge("v" * 43),
    )
    query = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
    assert query["kc_idp_hint"] == "x"  # the endpoint's own query is kept
    assert query["state"] == "the-state" and query["nonce"] == "the-nonce"
    assert query["code_challenge_method"] == "S256"
    assert query["code_challenge"] == code_challenge("v" * 43) != "v" * 43
    assert "client_secret" not in url


# --- security review round 1 on PR #279 -----------------------------------------------------------

OTHER_TENANT = "00000000-0000-4000-8000-0000000000ee"
OTHER_ISSUER = "https://idp.example.org/realms/other"


def _other_tenant(idp: LocalIdP, tenant: str = OTHER_TENANT) -> None:
    """The token the provider issues is from ``tenant``: its ``tid`` and the issuer naming it."""
    idp.claims["tid"] = tenant
    idp.claims["iss"] = f"https://login.microsoftonline.com/{tenant}/v2.0"


async def _sign_in(
    harness: RealM01Harness, idp: LocalIdP, verifier: str = "v-1"
) -> tuple[httpx.Response, httpx.Response | None]:
    """Start, consent and callback at ``idp``; then ``completeLogin`` when there is a handoff."""
    async with _app(harness, idp) as client:
        grant = idp.consent(await _start(client, idp.provider, verifier))
        back = await _callback(client, idp.provider, {"code": grant.code, "state": grant.state})
        if back.status_code != 302:
            return back, None
        return back, await _complete(client, _handoff(back), verifier)


async def test_a_subject_from_another_issuer_does_not_sign_in_as_the_existing_link(
    harness: RealM01Harness,
) -> None:
    """P2-1: Ana is linked under identity provider A. The operator repoints ``oidc`` at B, whose
    user carries the **same** ``sub``. B's token validates -- the issuer is the configured one --
    and must still match no login method: the answer is the no-such-account one, and no session
    exists for Ana."""
    first = LocalIdP("oidc", client_secret=CLIENT_SECRET)
    await harness.member("ana@example.com", "A", "viewer")
    _configure(harness, first)
    ana = _link(harness, "ana@example.com", first)

    second = LocalIdP("oidc", client_secret=CLIENT_SECRET)
    second.discovery["issuer"] = OTHER_ISSUER
    second.discovery_url = f"{OTHER_ISSUER}/.well-known/openid-configuration"
    second.claims["iss"] = OTHER_ISSUER
    assert second.claims["sub"] == first.claims["sub"]
    _configure(harness, second)  # the operator's reconfiguration: the issuer is now B's
    back, done = await _sign_in(harness, second)

    assert back.status_code == 302  # the token was valid; only the link refuses it
    assert done is not None and done.status_code == 400, done and done.text
    assert done.json()["error"]["code"] == "auth.handoff_invalid"
    assert _sessions(harness, ana) == []


async def test_the_link_still_signs_in_at_the_issuer_it_was_made_under(
    harness: RealM01Harness,
) -> None:
    """The control for the test above: the same link, at its own issuer, is a session -- so the
    refusal there is the issuer and not a link that matches nothing at all."""
    idp = LocalIdP("oidc", client_secret=CLIENT_SECRET)
    await harness.member("ana@example.com", "A", "viewer")
    _configure(harness, idp)
    ana = _link(harness, "ana@example.com", idp)
    _, done = await _sign_in(harness, idp)
    assert done is not None and done.status_code == 200, done and done.text
    assert _sessions(harness, ana) == ["oidc"]


async def test_a_microsoft_token_from_another_tenant_is_refused_by_default(
    harness: RealM01Harness,
) -> None:
    """P2-2: configured for the recorded tenant, a fully valid token from another tenant -- its
    issuer agreeing with its own ``tid`` -- is refused at the callback, and nothing is handed
    off."""
    idp = LocalIdP("microsoft", client_secret=CLIENT_SECRET)
    _other_tenant(idp)
    await _refused_at_callback(harness, idp)


@pytest.mark.parametrize("audience", ["organizations", "common"])
async def test_a_microsoft_token_from_another_tenant_is_accepted_only_with_the_opt_in(
    harness: RealM01Harness, audience: str
) -> None:
    """The same token, with the operator's explicit wider audience, signs in the user linked under
    that tenant."""
    idp = LocalIdP("microsoft", client_secret=CLIENT_SECRET, tenant=audience)
    _other_tenant(idp)
    await harness.member("ana@example.com", "A", "viewer")
    _configure(harness, idp)
    ana = _link(harness, "ana@example.com", idp)
    _, done = await _sign_in(harness, idp)
    assert done is not None and done.status_code == 200, done and done.text
    assert _sessions(harness, ana) == ["microsoft"]


async def test_a_microsoft_link_under_one_tenant_is_not_the_same_subject_in_another(
    harness: RealM01Harness,
) -> None:
    """With ``common``, a ``sub`` linked under tenant A and presented by tenant B matches nothing:
    the stored issuer is the token's own tenant issuer."""
    idp = LocalIdP("microsoft", client_secret=CLIENT_SECRET, tenant="common")
    await harness.member("ana@example.com", "A", "viewer")
    _configure(harness, idp)
    ana = _link(harness, "ana@example.com", idp)  # under the recorded tenant
    _other_tenant(idp)
    _, done = await _sign_in(harness, idp)
    assert done is not None and done.json()["error"]["code"] == "auth.handoff_invalid"
    assert _sessions(harness, ana) == []


async def test_a_microsoft_entry_with_no_tenant_is_not_configured(harness: RealM01Harness) -> None:
    """An entry written before the tenant was required names no issuer: the start answers
    not-configured and nothing is fetched, rather than falling back to ``common``."""
    idp = LocalIdP("microsoft", client_secret=CLIENT_SECRET)
    harness.su.execute(
        "UPDATE m01_identity.installation_auth_settings SET sign_in_providers = %s::jsonb",
        (json.dumps({"microsoft": {"client_id": idp.client_id, "secret_handle": HANDLE}}),),
    )
    async with _app(harness, idp) as client:
        started = await client.post(
            "/v1/auth/login/start", json={"provider": "microsoft", "verifier_hash": sha256("v")}
        )
    assert started.status_code == 400
    assert started.json()["error"]["code"] == "auth.provider_not_configured"
    assert idp.requests == []


async def test_a_second_factor_user_signing_in_through_a_provider_gets_the_challenge(
    harness: RealM01Harness,
) -> None:
    """P2-3: an operator enrolled in two-factor completes a Google sign-in and is answered with the
    second-factor challenge -- no session, no cookie -- and the correct TOTP code then mints the
    session."""
    idp = LocalIdP("google", client_secret=CLIENT_SECRET)
    await harness.user("op@example.com", operator=True, two_factor=True)
    await harness.member("op@example.com", "A", "owner")
    _configure(harness, idp)
    op = _link(harness, "op@example.com", idp)
    async with _app(harness, idp) as client:
        grant = idp.consent(await _start(client, "google", "v-1"))
        back = await _callback(client, "google", {"code": grant.code, "state": grant.state})
        challenged = await _complete(client, _handoff(back), "v-1")
        assert challenged.status_code == 200, challenged.text
        assert challenged.json()["second_factor_required"] is True
        assert "access_token" not in challenged.json()
        assert "set-cookie" not in challenged.headers
        assert _sessions(harness, op) == []
        wrong = await client.post(
            "/v1/auth/login/second-factor",
            json={"attempt_id": challenged.json()["attempt_id"], "code": "000000"},
            headers={"Origin": UI_ORIGIN, "X-OAF-Auth": "1"},
        )
        assert wrong.status_code != 200 and _sessions(harness, op) == []
        done = await client.post(
            "/v1/auth/login/second-factor",
            json={
                "attempt_id": challenged.json()["attempt_id"],
                "code": harness.totp("op@example.com"),
            },
            headers={"Origin": UI_ORIGIN, "X-OAF-Auth": "1"},
        )
    assert done.status_code == 200, done.text
    assert done.json()["access_token"]
    assert "set-cookie" in done.headers
    assert _sessions(harness, op) == ["google"]


async def test_a_provider_removed_between_start_and_callback_is_refused(
    harness: RealM01Harness,
) -> None:
    idp = LocalIdP("google", client_secret=CLIENT_SECRET)
    await harness.member("ana@example.com", "A", "viewer")
    _configure(harness, idp)
    _link(harness, "ana@example.com", idp)
    async with _app(harness, idp) as client:
        grant = idp.consent(await _start(client, "google", "v-1"))
        harness.su.execute(
            "UPDATE m01_identity.installation_auth_settings SET sign_in_providers = '{}'"
        )
        back = await _callback(client, "google", {"code": grant.code, "state": grant.state})
    assert back.status_code == 502
    assert back.json()["error"]["code"] == "auth.provider_error"
    assert not grant.redeemed and _handoffs(harness) == 0


@pytest.mark.parametrize("tid", [None, "not-a-tenant", OTHER_TENANT.upper()])
async def test_client_refuses_a_microsoft_token_with_no_or_a_malformed_tid(tid: str | None) -> None:
    idp = LocalIdP("microsoft", client_secret=CLIENT_SECRET, tenant="common")
    if tid is None:
        del idp.claims["tid"]
    else:
        idp.claims["tid"] = tid
        idp.claims["iss"] = f"https://login.microsoftonline.com/{tid}/v2.0"
    assert await _provider_error(_round_trip(idp))


async def test_client_admits_personal_accounts_only_under_consumers_or_common() -> None:
    """``organizations`` refuses the personal-account tenant; ``consumers`` refuses an
    organisation's; ``consumers`` admits a personal account."""
    personal = LocalIdP("microsoft", client_secret=CLIENT_SECRET, tenant="organizations")
    _other_tenant(personal, MICROSOFT_CONSUMER_TENANT)
    assert await _provider_error(_round_trip(personal))
    work = LocalIdP("microsoft", client_secret=CLIENT_SECRET, tenant="consumers")
    assert await _provider_error(_round_trip(work))
    home = LocalIdP("microsoft", client_secret=CLIENT_SECRET, tenant="consumers")
    _other_tenant(home, MICROSOFT_CONSUMER_TENANT)
    assert (await _round_trip(home)).issuer == home.claims["iss"]


@pytest.mark.parametrize("claim", ["iat", "nbf"])
async def test_client_refuses_a_token_issued_in_the_future(claim: str) -> None:
    idp = LocalIdP("google", client_secret=CLIENT_SECRET)
    idp.claims[claim] = int(time.time()) + 600  # past the 60 s leeway
    assert await _provider_error(_round_trip(idp))


async def test_client_secret_post_is_used_when_basic_is_not_offered() -> None:
    idp = LocalIdP("oidc", client_secret=CLIENT_SECRET)
    idp.discovery["token_endpoint_auth_methods_supported"] = ["client_secret_post"]
    assert (await _round_trip(idp)).subject == idp.claims["sub"]
    token_request = next(r for r in idp.requests if r.method == "POST")
    assert "authorization" not in token_request.headers
    assert parse_qs(token_request.content.decode())["client_secret"] == [CLIENT_SECRET]


async def test_a_resolver_that_never_answers_is_held_to_the_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import asyncio

    monkeypatch.setattr(oidc, "FETCH_DEADLINE_SECONDS", 0.2)

    async def stalls(host: str) -> list[str]:
        await asyncio.sleep(30)
        return [PUBLIC_ADDRESS]

    fetch = ProviderFetch(
        transport=httpx.MockTransport(lambda r: httpx.Response(200)), resolve=stalls
    )
    started = time.monotonic()
    try:
        assert await _provider_error(fetch.get_json("https://idp.example.org/x"))
    finally:
        await fetch.aclose()
    assert time.monotonic() - started < 5
