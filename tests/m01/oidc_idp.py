# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A local identity provider that replays the recorded responses under ``fixtures/oidc/``.

It answers the provider's own URLs through an ``httpx.MockTransport``, so ``ProviderFetch`` runs
unchanged: its https, public-address and no-redirect checks see the recorded hosts, and the resolver
the tests pass it answers a public documentation address for exactly those hosts.

* **Discovery** and **JWKS** are the recorded documents. Each recorded key gets the public numbers
  of a key pair generated for this run (the fixtures carry no key material).
* **Authorize** is ``consent``: what a person's browser does at the provider. It reads the
  authorization URL ``startRedirectLogin`` answered, keeps its nonce, PKCE challenge and redirect
  URI, and hands back a code and the state, as the provider's redirect to the callback would.
* **Token** checks what a real provider checks -- the grant type, the code, the redirect URI, the
  PKCE verifier against the challenge, the client id and secret -- and answers the recorded token
  response with an ID token signed now, from the recorded claims plus the attempt's nonce.

The knobs (``sign_with``, ``claims``) make it misbehave the ways the refusal tests need.
"""

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa

FIXTURES = Path(__file__).parent / "fixtures" / "oidc"
PUBLIC_ADDRESS = "93.184.215.14"  # a global unicast address; nothing is ever sent to it


def _load(provider: str, name: str) -> Any:
    return json.loads((FIXTURES / provider / f"{name}.json").read_text())


def _new_key(jwk: dict[str, Any]) -> Any:
    if jwk["kty"] == "EC":
        return ec.generate_private_key(ec.SECP256R1())
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _public_jwk(jwk: dict[str, Any], key: Any) -> dict[str, Any]:
    if jwk["kty"] == "EC":
        numbers = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(key.public_key()))
    else:
        numbers = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    return {**numbers, **jwk}


def _algorithm(jwk: dict[str, Any]) -> str:
    return str(jwk.get("alg") or ("ES256" if jwk["kty"] == "EC" else "RS256"))


@dataclass
class Grant:
    """One consent: what the token endpoint will redeem ``code`` against."""

    code: str
    state: str
    nonce: str
    challenge: str
    redirect_uri: str
    redeemed: bool = False


@dataclass
class LocalIdP:
    provider: str
    client_secret: str
    discovery: dict[str, Any] = field(init=False)
    token_answer: dict[str, Any] = field(init=False)
    claims: dict[str, Any] = field(init=False)
    keys: dict[str, Any] = field(init=False, default_factory=dict)
    jwks: dict[str, Any] = field(init=False)
    grants: dict[str, Grant] = field(init=False, default_factory=dict)
    requests: list[httpx.Request] = field(init=False, default_factory=list)
    # A private key that is in no key set this provider publishes, for the wrong-key refusal.
    stranger: Any = field(init=False)
    # The client this provider has registered: the recorded ID token's audience. Fixed here, so a
    # test that changes ``claims["aud"]`` changes the token and not the registration.
    client_id: str = field(init=False)
    discovery_url: str = field(init=False)
    # Set to "stranger" to sign the ID token with the key the JWKS does not hold.
    sign_with: str | None = None
    # Microsoft only: the tenant the installation is configured for -- a tenant id, or one of
    # ``organizations``, ``consumers`` and ``common``. Defaults to the recorded token's own tenant,
    # the single-tenant configuration. The recorded document is the ``common`` endpoint's, so for a
    # tenant id it is served as that tenant's endpoint serves it: the tenant in every URL and an
    # issuer naming it rather than the ``{tenantid}`` template.
    tenant: str | None = None

    def __post_init__(self) -> None:
        self.discovery = _load(self.provider, "discovery")
        self.token_answer = _load(self.provider, "token")
        self.claims = _load(self.provider, "id_token_claims")
        if self.provider == "microsoft":
            self.tenant = self.tenant or str(self.claims["tid"])
            for name, value in list(self.discovery.items()):
                if isinstance(value, str) and "/common/" in value:
                    self.discovery[name] = value.replace("/common/", f"/{self.tenant}/")
            if self.tenant not in ("organizations", "consumers", "common"):
                self.discovery["issuer"] = self.configured_issuer
        # Where the document is served: fixed at load, so a test that rewrites the document's
        # ``issuer`` is still answered at the address it was fetched from.
        self.discovery_url = f"{self.configured_issuer}/.well-known/openid-configuration"
        self.client_id = str(self.claims["aud"])
        recorded = _load(self.provider, "jwks")
        published = []
        for jwk in recorded["keys"]:
            key = _new_key(jwk)
            self.keys[jwk["kid"]] = (key, jwk)
            published.append(_public_jwk(jwk, key))
        self.jwks = {"keys": published}
        signing = next(j for j in recorded["keys"] if j.get("use", "sig") == "sig")
        self.stranger = _new_key(signing)

    @property
    def issuer(self) -> str:
        return str(self.discovery["issuer"])

    @property
    def configured_issuer(self) -> str:
        """The issuer A134 records for this provider: none for Google (its fixed one is used),
        Microsoft's tenant issuer, or the generic provider's issuer."""
        if self.provider == "google":
            return "https://accounts.google.com"
        if self.provider == "microsoft":
            return f"https://login.microsoftonline.com/{self.tenant}/v2.0"
        return self.issuer

    @property
    def hosts(self) -> set[str]:
        urls = [self.discovery[k] for k in ("authorization_endpoint", "token_endpoint", "jwks_uri")]
        urls.append(self.discovery_url)
        return {str(urlsplit(u).hostname) for u in urls}

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    async def resolve(self, host: str) -> list[str]:
        if host in self.hosts:
            return [PUBLIC_ADDRESS]
        raise OSError(f"no such host in the recording: {host}")

    # --- the browser's part ---------------------------------------------------------------------

    def consent(self, authorization_url: str) -> Grant:
        parts = urlsplit(authorization_url)
        endpoint = urlsplit(self.discovery["authorization_endpoint"])
        assert (parts.scheme, parts.netloc, parts.path) == (
            endpoint.scheme,
            endpoint.netloc,
            endpoint.path,
        ), authorization_url
        query = {k: v[0] for k, v in parse_qs(parts.query).items()}
        assert query["response_type"] == "code"
        assert query["client_id"] == self.client_id
        assert query["code_challenge_method"] == "S256"
        assert set(query["scope"].split()) >= {"openid"}
        grant = Grant(
            code=secrets.token_urlsafe(24),
            state=query["state"],
            nonce=query["nonce"],
            challenge=query["code_challenge"],
            redirect_uri=query["redirect_uri"],
        )
        self.grants[grant.code] = grant
        return grant

    # --- the provider's endpoints ---------------------------------------------------------------

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        url = str(request.url).split("?", 1)[0]
        if request.method == "GET" and url == self.discovery_url:
            return httpx.Response(200, json=self.discovery)
        if request.method == "GET" and url == self.discovery["jwks_uri"]:
            return httpx.Response(200, json=self.jwks)
        if request.method == "POST" and url == self.discovery["token_endpoint"]:
            return self._token(request)
        return httpx.Response(404)

    def _client_ok(self, request: httpx.Request, form: dict[str, str]) -> bool:
        header = request.headers.get("authorization")
        methods = self.discovery["token_endpoint_auth_methods_supported"]
        if header is not None:
            if "client_secret_basic" not in methods or not header.startswith("Basic "):
                return False
            user, _, password = base64.b64decode(header[6:]).decode().partition(":")
            return (unquote(user), unquote(password)) == (self.client_id, self.client_secret)
        if "client_secret_post" not in methods:
            return False
        return (form.get("client_id"), form.get("client_secret")) == (
            self.client_id,
            self.client_secret,
        )

    def _token(self, request: httpx.Request) -> httpx.Response:
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        grant = self.grants.get(form.get("code", ""))
        if (
            form.get("grant_type") != "authorization_code"
            or grant is None
            or grant.redeemed
            or form.get("redirect_uri") != grant.redirect_uri
            or not self._client_ok(request, form)
        ):
            return httpx.Response(400, json={"error": "invalid_grant"})
        verifier = form.get("code_verifier", "")
        digest = hashlib.sha256(verifier.encode()).digest()
        if base64.urlsafe_b64encode(digest).rstrip(b"=").decode() != grant.challenge:
            return httpx.Response(400, json={"error": "invalid_grant"})
        grant.redeemed = True
        return httpx.Response(200, json={**self.token_answer, "id_token": self.id_token(grant)})

    def id_token(self, grant: Grant) -> str:
        now = int(time.time())
        claims = {"iat": now, "nbf": now, "exp": now + 3600, "nonce": grant.nonce, **self.claims}
        kid, (key, jwk) = next(
            (kid, entry) for kid, entry in self.keys.items() if entry[1].get("use", "sig") == "sig"
        )
        if self.sign_with == "stranger":
            key = self.stranger
        return jwt.encode(claims, key, algorithm=_algorithm(jwk), headers={"kid": kid})
