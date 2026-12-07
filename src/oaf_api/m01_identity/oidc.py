# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Redirect sign-in: Google, Microsoft and a generic OIDC provider (M01 section 3, oaf-api#130).

``startRedirectLogin`` and ``handleProviderCallback``, served by ``oaf-auth``. The flow is the OIDC
authorization code flow with PKCE:

1. **Start.** The provider must be configured (``installation_auth_settings.sign_in_providers``,
   written by A134). Its discovery document is fetched, and a ``login_attempts`` row is written with
   the browser's verifier hash (ADR 0009 point 4), the sha256 of a fresh ``state``, a fresh
   ``nonce`` and a fresh PKCE ``code_verifier``. The answer is the provider's authorization URL with
   the state, the nonce and the S256 code challenge.
2. **Callback.** The attempt is claimed by its state in one statement that also clears the nonce and
   the PKCE verifier, so a state is redeemed once (``CLAIM_ATTEMPT``). The client secret is read
   through M3's internal call ``read_installation_secret`` (purpose ``sign_in_provider``; this
   process holds no M3 code and no grant on any M3 function, R23), the code is exchanged at the
   token endpoint with the PKCE verifier, and the ID token is validated: the signature against the
   provider's JWKS, the issuer (for Microsoft, the tenant the operator configured), the audience
   (and ``azp`` when there are several), the expiry and the nonce. The callback then writes the
   one-time handoff code onto the attempt with the user named by the ``login_methods`` row for this
   provider, **this issuer** and this subject, and redirects to the recorded UI origin with the
   code **in the fragment**. It sets no cookie: ``completeLogin`` does that, under the ``Origin``
   and ``X-OAF-Auth`` checks (ADR 0009 point 4).

**A subject with no ``login_methods`` row still gets a handoff code, with no user.** Contract M01
section 3 makes ``completeLogin`` answer ``auth.handoff_invalid`` for a NULL ``user_id``, the same
answer as an unknown code, so the callback does not answer differently for a known and an unknown
account. Nothing here creates a user or links one by email: the provider's ``email`` claim is never
read, so an address someone controls at a provider is not a way into an account that address
belongs to here.

**How the fetches leave the process.** Repository rule 8 names the installation's sign-in providers
among the direct calls, so discovery, JWKS and token requests go straight out over HTTPS from this
process (``ProviderFetch``), not through ``M10.proxy_fetch``. Because a generic OIDC issuer is
operator-supplied, every request is held to the same rules: an ``https://`` URL with a host and no
userinfo; a host whose every resolved address is a global unicast address (no loopback, private,
link-local, shared or reserved range); **no redirect followed**, so a provider cannot bounce a fetch
to an address the check did not see; a 5 second timeout per operation, 15 seconds for the whole
request **counted from before the name lookup**, so a resolver that never answers is held to the
same deadline as a provider that never answers, and a 1 MiB cap on the body. The address check
and the connection resolve the host separately, so a name that changes its answer between the two
is held by TLS certificate verification (on, and not configurable here), not by the check.

**Nothing secret is logged by this module.** The client secret, the PKCE verifier, the tokens the
provider answers with and the handoff code never reach a log record, an error or a response other
than the one they are for; a provider's error body is not read. The authorization code arrives in
the callback's query string, as the code flow puts it, so a server access log in front of this
process can record it; it is single use and worthless without the PKCE verifier, which never
leaves this process except to the token endpoint.
"""

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import re
import secrets
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol
from urllib.parse import quote, urlencode, urlsplit

import httpx
import jwt
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.contracts.m17_setup import PublicOrigins
from oaf_kernel.db.scope import no_tenant_transaction
from oaf_kernel.errors import ApiError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.cookieless import cookieless_client

logger = logging.getLogger(__name__)

Provider = Literal["google", "microsoft", "oidc"]
PROVIDERS: tuple[Provider, ...] = ("google", "microsoft", "oidc")

# Google's issuer is fixed. Google documents both spellings of it in an ID token.
GOOGLE_ISSUER = "https://accounts.google.com"
GOOGLE_TOKEN_ISSUERS = frozenset({GOOGLE_ISSUER, "accounts.google.com"})

# Microsoft's issuer is the operator's (A134, security review round 1 on oaf-api#279):
# ``https://login.microsoftonline.com/<tenant>/v2.0``, where ``<tenant>`` is **one Entra tenant id**
# -- the default and the only form that names one organisation -- or one of the three words that
# widen it, each an explicit choice the operator writes: ``organizations`` (any work or school
# tenant), ``consumers`` (personal Microsoft accounts) or ``common`` (both). Nothing is assumed when
# no issuer is stored: the provider is not configured. ``MICROSOFT_ISSUER_PATTERN`` is spelled
# identically in A134 (``0021_login_method_issuer``) and the route, and a test asserts the three
# agree.
MICROSOFT_TENANT_ID = "[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"
# Two pieces only so A134 can hold the same spelling inside its line length.
MICROSOFT_ISSUER_HOST = "^https://login[.]microsoftonline[.]com/"
MICROSOFT_ISSUER_TENANT = f"({MICROSOFT_TENANT_ID}|organizations|consumers|common)/v2[.]0$"
MICROSOFT_ISSUER_PATTERN = MICROSOFT_ISSUER_HOST + MICROSOFT_ISSUER_TENANT
MICROSOFT_ISSUER_TEMPLATE = "https://login.microsoftonline.com/{tenantid}/v2.0"
# The tenant Microsoft issues every personal account's token from.
MICROSOFT_CONSUMER_TENANT = "9188040d-6c67-4c5b-b112-36a304b66dad"
_MICROSOFT_TENANT = re.compile(f"^{MICROSOFT_TENANT_ID}$")

SCOPE = "openid email profile"
# The provider round trip: a person choosing an account and consenting. The attempt is refused at
# the callback after this, and its 60 s handoff window starts only once the callback has run.
ATTEMPT_LIFETIME_SECONDS = 600
# Where the callback sends the browser on the UI origin, with ``#code=<handoff code>``: the same
# shape as the email links (``/auth/verify-email#token=``), the code in the fragment and never the
# query, so it stays out of server logs (ADR 0009 point 4).
HANDOFF_PATH = "/auth/callback"
# Signature algorithms accepted on an ID token. Asymmetric only: never ``none`` and never an HMAC
# algorithm, which would make the client secret a signing key anyone holding it could use.
ALGORITHMS = frozenset({"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384"})
CLOCK_SKEW_SECONDS = 60
SUBJECT_MAX = 255
PARAM_MAX = 8192  # a callback parameter longer than this is not one a provider sent
VERIFIER_HASH = re.compile(r"^[0-9a-f]{64}$")

FETCH_TIMEOUT_SECONDS = 5.0
FETCH_BODY_MAX = 1024 * 1024
FETCH_DEADLINE_SECONDS = 15.0  # the whole request: a provider sending a byte every 4 s is refused
CACHE_SECONDS = 600

# M01 section 5's statuses for the two codes this module raises.
PROVIDER_ERROR = "auth.provider_error"  # 502
NOT_CONFIGURED = "auth.provider_not_configured"  # 400


def provider_error() -> ApiError:
    return ApiError(PROVIDER_ERROR, status=502)


def not_configured() -> ApiError:
    return ApiError(NOT_CONFIGURED, status=400)


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def code_challenge(verifier: str) -> str:
    """RFC 7636's S256 challenge: base64url of the verifier's sha256, without padding."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


# ---------------------------------------------------------------------------------- fetching

Resolver = Callable[[str], Awaitable[Sequence[str]]]


async def resolve_host(host: str) -> list[str]:
    """Every address ``host`` resolves to, as text."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, 443, type=0, proto=0)
    return sorted({str(info[4][0]) for info in infos})


def _public(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


class ProviderFetch:
    """The one way this module reaches a provider: HTTPS, public addresses, no redirects.

    ``transport`` and ``resolve`` are the seams the recorded tests replace: the transport with a
    local identity provider that replays recorded responses, the resolver with one that answers a
    public address for the recorded hosts. The checks themselves are never replaced.
    """

    def __init__(
        self,
        transport: httpx.AsyncBaseTransport | None = None,
        resolve: Resolver = resolve_host,
        timeout: float = FETCH_TIMEOUT_SECONDS,
    ) -> None:
        # Shared by every sign-in, so no cookie jar (oaf-api#610).
        self._client = cookieless_client(
            transport=transport, timeout=timeout, follow_redirects=False, trust_env=False
        )
        self._resolve = resolve

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _check(self, url: str) -> None:
        """Refuse anything but an ``https://`` URL whose host resolves only to public addresses."""
        try:
            parts = urlsplit(url)
            host = parts.hostname
            parts.port  # noqa: B018 - raises on a malformed port
        except ValueError:
            raise provider_error() from None
        if parts.scheme != "https" or not host or parts.username is not None or parts.fragment:
            raise provider_error()
        try:
            addresses = [host] if _is_ip_literal(host) else list(await self._resolve(host))
        except OSError:
            raise provider_error() from None
        if not addresses or not all(_public(a) for a in addresses):
            logger.warning("sign-in provider host refused: not a public address")
            raise provider_error()

    async def _send(self, request: httpx.Request) -> dict[str, Any]:
        try:
            # The deadline covers the name lookup too: a resolver that never answers is refused
            # after 15 s like a provider that never answers.
            async with asyncio.timeout(FETCH_DEADLINE_SECONDS):
                await self._check(str(request.url))
                body = await self._read(request)
        except TimeoutError:
            raise provider_error() from None
        try:
            document = json.loads(bytes(body))
        except ValueError:
            raise provider_error() from None
        if not isinstance(document, dict):
            raise provider_error()
        return document

    async def _read(self, request: httpx.Request) -> bytearray:
        try:
            response = await self._client.send(request, stream=True)
        except httpx.HTTPError:
            raise provider_error() from None
        try:
            if response.status_code != 200:
                # The body is not read: a provider's error body can quote what was sent to it.
                logger.warning("sign-in provider answered HTTP %s", response.status_code)
                raise provider_error()
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body.extend(chunk)
                if len(body) > FETCH_BODY_MAX:
                    raise provider_error()
        except httpx.HTTPError:
            raise provider_error() from None
        finally:
            await response.aclose()
        return body

    async def get_json(self, url: str) -> dict[str, Any]:
        return await self._send(
            self._client.build_request("GET", url, headers={"Accept": "application/json"})
        )

    async def post_form(
        self, url: str, form: Mapping[str, str], headers: Mapping[str, str]
    ) -> dict[str, Any]:
        return await self._send(
            self._client.build_request(
                "POST",
                url,
                content=urlencode(form).encode(),
                headers={
                    "Accept": "application/json",
                    "Content-Type": "application/x-www-form-urlencoded",
                    **headers,
                },
            )
        )


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return False
    return True


# ---------------------------------------------------------------------------------- the protocol


@dataclass(frozen=True)
class ProviderConfig:
    """One configured provider, as A134 recorded it. ``secret_handle`` is an M3 reference.
    ``issuer`` is Google's fixed one, Microsoft's tenant issuer, or the generic provider's."""

    kind: Provider
    client_id: str
    issuer: str
    secret_handle: str


@dataclass(frozen=True)
class Discovery:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    token_auth_methods: tuple[str, ...]


def _https(value: Any) -> str:
    if not isinstance(value, str) or not value.startswith("https://"):
        raise provider_error()
    return value


class OidcClient:
    """Discovery, the authorization URL, the code exchange and ID-token validation.

    Discovery documents and key sets are cached for ten minutes per issuer and per ``jwks_uri``; a
    token signed with a key id the cached set does not hold refetches the set once, which is how a
    provider's key rotation is picked up.
    """

    def __init__(self, fetch: ProviderFetch, *, clock: Callable[[], float] = time.monotonic):
        self._fetch = fetch
        self._clock = clock
        self._discovery: dict[str, tuple[float, Discovery]] = {}
        self._keys: dict[str, tuple[float, jwt.PyJWKSet]] = {}

    async def aclose(self) -> None:
        await self._fetch.aclose()

    async def discover(self, config: ProviderConfig) -> Discovery:
        cached = self._discovery.get(config.issuer)
        if cached is not None and self._clock() - cached[0] < CACHE_SECONDS:
            return cached[1]
        issuer = config.issuer.rstrip("/")
        if "?" in issuer or "#" in issuer:
            raise provider_error()  # OIDC discovery: an issuer has no query and no fragment
        document = await self._fetch.get_json(f"{issuer}/.well-known/openid-configuration")
        expected = _discovery_issuer(config)
        # OIDC Discovery section 4.3: the document's issuer is exactly the one it was fetched for.
        # Microsoft's multi-tenant endpoints name a template, which the token check fills in.
        if document.get("issuer") not in expected:
            logger.warning("sign-in provider discovery names another issuer")
            raise provider_error()
        methods = document.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
        if not isinstance(methods, list):
            raise provider_error()
        found = Discovery(
            issuer=str(document["issuer"]),
            authorization_endpoint=_https(document.get("authorization_endpoint")),
            token_endpoint=_https(document.get("token_endpoint")),
            jwks_uri=_https(document.get("jwks_uri")),
            token_auth_methods=tuple(m for m in methods if isinstance(m, str)),
        )
        self._discovery[config.issuer] = (self._clock(), found)
        return found

    def authorization_url(
        self,
        discovery: Discovery,
        config: ProviderConfig,
        *,
        redirect_uri: str,
        state: str,
        nonce: str,
        challenge: str,
    ) -> str:
        query = urlencode(
            {
                "response_type": "code",
                "client_id": config.client_id,
                "redirect_uri": redirect_uri,
                "scope": SCOPE,
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        endpoint = discovery.authorization_endpoint
        return f"{endpoint}{'&' if urlsplit(endpoint).query else '?'}{query}"

    async def exchange(
        self,
        discovery: Discovery,
        config: ProviderConfig,
        *,
        client_secret: str,
        code: str,
        redirect_uri: str,
        code_verifier: str,
    ) -> str:
        """The ID token the token endpoint answers for ``code``. Nothing else of the answer is
        kept: the access token it may carry is never used, stored or logged."""
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
        }
        headers: dict[str, str] = {}
        if "client_secret_basic" in discovery.token_auth_methods:
            # RFC 6749 section 2.3.1: each part form-encoded before the basic scheme joins them.
            pair = f"{quote(config.client_id, safe='')}:{quote(client_secret, safe='')}"
            headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
        elif "client_secret_post" in discovery.token_auth_methods:
            form["client_id"] = config.client_id
            form["client_secret"] = client_secret
        else:
            logger.warning("sign-in provider offers no client-secret authentication")
            raise provider_error()
        answer = await self._fetch.post_form(discovery.token_endpoint, form, headers)
        id_token = answer.get("id_token")
        if not isinstance(id_token, str) or not id_token:
            raise provider_error()
        return id_token

    async def _key_set(self, jwks_uri: str, *, refresh: bool) -> jwt.PyJWKSet:
        cached = self._keys.get(jwks_uri)
        if not refresh and cached is not None and self._clock() - cached[0] < CACHE_SECONDS:
            return cached[1]
        document = await self._fetch.get_json(jwks_uri)
        entries = document.get("keys")
        # PyJWKSet skips a key it cannot use but not an entry that is not an object at all.
        if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
            raise provider_error()
        try:
            keys = jwt.PyJWKSet.from_dict(document)
        except (jwt.PyJWKSetError, jwt.InvalidKeyError):
            raise provider_error() from None
        self._keys[jwks_uri] = (self._clock(), keys)
        return keys

    async def _signing_key(self, jwks_uri: str, header: Mapping[str, Any]) -> jwt.PyJWK:
        kid = header.get("kid")
        for refresh in (False, True):
            keys = await self._key_set(jwks_uri, refresh=refresh)
            usable = [k for k in keys.keys if k.public_key_use in (None, "sig")]
            match = [k for k in usable if k.key_id == kid] if kid is not None else usable
            if len(match) == 1:
                return match[0]
            if kid is None:
                break  # no key id and not exactly one key: nothing to choose by
        logger.warning("ID token signed with a key the provider's key set does not hold")
        raise provider_error()

    async def validate(
        self, discovery: Discovery, config: ProviderConfig, id_token: str, *, nonce: str
    ) -> "Identity":
        """The ID token's issuer and subject, once the token is proved to be this provider's, for
        this client, current, and for this attempt. Any failure is ``auth.provider_error``."""
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.PyJWTError:
            raise provider_error() from None
        algorithm = header.get("alg")
        if algorithm not in ALGORITHMS:
            raise provider_error()
        key = await self._signing_key(discovery.jwks_uri, header)
        if key.algorithm_name != algorithm:
            # The key's algorithm: the JWK's own ``alg``, or the library's default for its key type
            # when it publishes none (RS256 for RSA, as Microsoft's keys are used). A token naming
            # any other algorithm is refused rather than verified with a key not meant for it.
            raise provider_error()
        try:
            claims = jwt.decode(
                id_token,
                key=key,
                algorithms=[algorithm],
                audience=config.client_id,
                leeway=CLOCK_SKEW_SECONDS,
                options={
                    "require": ["iss", "aud", "exp", "iat", "sub", "nonce"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_iat": True,
                    "verify_aud": True,
                    "verify_iss": False,  # checked below: Google and Microsoft need more than ==
                },
            )
        except jwt.PyJWTError:
            raise provider_error() from None
        issuer = _verified_issuer(config, discovery, claims)
        if issuer is None:
            raise provider_error()
        audience = claims["aud"]
        several = isinstance(audience, list) and len(audience) > 1
        if several and claims.get("azp") != config.client_id:
            raise provider_error()  # OIDC Core 3.1.3.7 point 4
        presented = claims["nonce"]
        if not isinstance(presented, str) or not hmac.compare_digest(
            presented.encode(), nonce.encode()
        ):
            raise provider_error()
        subject = claims["sub"]
        if not isinstance(subject, str) or not subject or len(subject) > SUBJECT_MAX:
            raise provider_error()
        return Identity(issuer=issuer, subject=subject)


@dataclass(frozen=True)
class Identity:
    """Who an ID token is about: the issuer that vouched for the subject, and the subject.

    A subject is unique only within its issuer (OIDC Core 2, ``sub``), so a login method is keyed by
    both (security review round 1 on oaf-api#279): a generic provider repointed at another issuer,
    or a Microsoft token from another tenant, names a subject that matches no existing link.
    """

    issuer: str
    subject: str


def _microsoft_tenant(issuer: str) -> str | None:
    """The ``<tenant>`` part of a configured Microsoft issuer, or ``None`` if it is not one."""
    match = re.fullmatch(MICROSOFT_ISSUER_PATTERN, issuer)
    return None if match is None else match.group(1)


def _discovery_issuer(config: ProviderConfig) -> tuple[str, ...]:
    """The issuer a provider's discovery document must name."""
    if config.kind != "microsoft":
        return (config.issuer,)
    tenant = _microsoft_tenant(config.issuer)
    if tenant is None:
        raise provider_error()
    if tenant in ("organizations", "common"):
        return (MICROSOFT_ISSUER_TEMPLATE,)
    if tenant == "consumers":
        consumer = MICROSOFT_ISSUER_TEMPLATE.replace("{tenantid}", MICROSOFT_CONSUMER_TENANT)
        return (consumer, MICROSOFT_ISSUER_TEMPLATE)
    return (config.issuer,)


def _verified_issuer(
    config: ProviderConfig, discovery: Discovery, claims: Mapping[str, Any]
) -> str | None:
    """The issuer a login method is matched under, or ``None`` when the token's is refused.

    Google's is the canonical spelling whichever of its two the token used. Microsoft's is the
    token's own tenant issuer, and only for a ``tid`` the configured tenant admits: exactly that
    tenant by default; with ``organizations`` any tenant but the personal-account one; with
    ``consumers`` only that one; with ``common`` any. A generic provider's is its discovered one.
    """
    issuer = claims.get("iss")
    if config.kind == "google":
        return GOOGLE_ISSUER if issuer in GOOGLE_TOKEN_ISSUERS else None
    if config.kind == "microsoft":
        tenant = claims.get("tid")
        configured = _microsoft_tenant(config.issuer)
        if not isinstance(tenant, str) or not _MICROSOFT_TENANT.fullmatch(tenant):
            return None
        if configured is None or issuer != MICROSOFT_ISSUER_TEMPLATE.replace("{tenantid}", tenant):
            return None
        admitted = {
            "common": True,
            "organizations": tenant != MICROSOFT_CONSUMER_TENANT,
            "consumers": tenant == MICROSOFT_CONSUMER_TENANT,
        }.get(configured, tenant == configured)
        return issuer if admitted else None
    return issuer if isinstance(issuer, str) and issuer == discovery.issuer else None


# ---------------------------------------------------------------------------------- the service


class ReadsSignInSecret(Protocol):
    """M3's ``read_installation_secret``, as ``oaf-auth`` reaches it: an internal call that M3
    answers only for a secret whose stored purpose is ``sign_in_provider`` (R4, R23)."""

    async def read_installation_secret(self, secret_id: str) -> SecretValue: ...


class PublicOriginsSource(Protocol):
    async def get_public_origins(self) -> PublicOrigins: ...


_PROVIDERS = text("SELECT sign_in_providers FROM m01_identity.installation_auth_settings")
_START_ATTEMPT = text(
    "INSERT INTO m01_identity.login_attempts "
    "(verifier_hash, provider, state, nonce, code_verifier) "
    "VALUES (:verifier_hash, :provider, :state, :nonce, :code_verifier)"
)
# One statement claims the attempt and clears what redeems it, so a state is used once: a second
# callback with it, or a racing one, finds ``code_verifier`` NULL and claims nothing. The CTE's
# values are the row's before the update, which is how the cleared values are still returned.
CLAIM_ATTEMPT = text(
    "WITH claimed AS ("
    " SELECT id, nonce, code_verifier FROM m01_identity.login_attempts"
    " WHERE state = :state AND provider = :provider AND code_verifier IS NOT NULL"
    " AND nonce IS NOT NULL AND handoff_code_hash IS NULL"
    f" AND created_at > now() - interval '{ATTEMPT_LIFETIME_SECONDS} seconds'"
    " LIMIT 1 FOR UPDATE)"
    " UPDATE m01_identity.login_attempts a SET nonce = NULL, code_verifier = NULL"
    " FROM claimed WHERE a.id = claimed.id"
    " RETURNING a.id, claimed.nonce, claimed.code_verifier"
)
# The handoff: the user the login method for this provider, issuer and subject names (NULL when
# there is none), the code's hash, and the time its 60 s window starts from (M01 section 1,
# ``login_attempts``). A link recorded under another issuer matches nothing, which is the
# no-such-account answer: an issuer change never links a subject silently. A provider row with no
# issuer cannot exist (``0021_login_method_issuer``'s CHECK).
_ISSUE_HANDOFF = text(
    "UPDATE m01_identity.login_attempts SET handoff_code_hash = :code_hash, "
    "handoff_issued_at = now(), user_id = ("
    " SELECT user_id FROM m01_identity.login_methods WHERE provider = :provider"
    " AND issuer = :issuer AND subject = :subject) "
    "WHERE id = :id AND handoff_code_hash IS NULL"
)


def _config(kind: Provider, entry: Any) -> ProviderConfig | None:
    """The provider's configuration, or ``None`` when it is not fully configured."""
    if not isinstance(entry, dict):
        return None
    client_id, handle = entry.get("client_id"), entry.get("secret_handle")
    if not isinstance(client_id, str) or not client_id or not isinstance(handle, str) or not handle:
        return None
    if kind == "google":
        issuer: Any = GOOGLE_ISSUER
    else:
        issuer = entry.get("issuer")
        if not isinstance(issuer, str) or not issuer.startswith("https://"):
            return None
        if kind == "microsoft" and _microsoft_tenant(issuer) is None:
            return None  # stored before the tenant was required: not configured, never ``common``
    return ProviderConfig(kind=kind, client_id=client_id, issuer=issuer, secret_handle=handle)


def _single(params: Mapping[str, Sequence[str]], name: str) -> str | None:
    values = params.get(name) or []
    if len(values) != 1 or not values[0] or len(values[0]) > PARAM_MAX:
        return None
    return values[0]


class RedirectLogins:
    """``startRedirectLogin`` and ``handleProviderCallback``, as ``oaf_auth``."""

    def __init__(
        self,
        engine: AsyncEngine,
        origins: PublicOriginsSource,
        secrets_reader: ReadsSignInSecret,
        client: OidcClient,
    ) -> None:
        self._engine = engine
        self._origins = origins
        self._secrets = secrets_reader
        self._client = client

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _provider(self, kind: Provider) -> ProviderConfig | None:
        async with no_tenant_transaction(self._engine) as conn:
            configured = (await conn.execute(_PROVIDERS)).scalar_one()
        return _config(kind, (configured or {}).get(kind))

    async def _redirect_uri(self, kind: Provider) -> str:
        origin = (await self._origins.get_public_origins()).api_public_origin.rstrip("/")
        if not origin:
            raise ApiError("platform.unavailable", status=503)
        return f"{origin}/v1/auth/callback/{kind}"

    async def start(self, kind: Provider, verifier_hash: str) -> str:
        """``startRedirectLogin``: the provider's authorization URL for a new attempt."""
        if not VERIFIER_HASH.fullmatch(verifier_hash):
            raise ApiError("request.validation", status=400)
        config = await self._provider(kind)
        if config is None:
            raise not_configured()
        discovery = await self._client.discover(config)
        redirect_uri = await self._redirect_uri(kind)
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(64)
        async with no_tenant_transaction(self._engine) as conn:
            await conn.execute(
                _START_ATTEMPT,
                {
                    "verifier_hash": verifier_hash,
                    "provider": kind,
                    "state": _sha256(state),
                    "nonce": nonce,
                    "code_verifier": verifier,
                },
            )
        return self._client.authorization_url(
            discovery,
            config,
            redirect_uri=redirect_uri,
            state=state,
            nonce=nonce,
            challenge=code_challenge(verifier),
        )

    async def callback(self, kind: Provider, params: Mapping[str, Sequence[str]]) -> str:
        """``handleProviderCallback``: where to send the browser, with the handoff code in the
        fragment. Every refusal is ``auth.provider_error`` and leaves no usable handoff."""
        if params.get("error"):
            raise provider_error()
        state, code = _single(params, "state"), _single(params, "code")
        if state is None or code is None:
            raise provider_error()
        async with no_tenant_transaction(self._engine) as conn:
            attempt = (
                await conn.execute(CLAIM_ATTEMPT, {"state": _sha256(state), "provider": kind})
            ).first()
        if attempt is None:
            raise provider_error()
        config = await self._provider(kind)
        if config is None:
            raise provider_error()
        origins = await self._origins.get_public_origins()
        if not origins.ui_origins:
            raise ApiError("platform.unavailable", status=503)
        discovery = await self._client.discover(config)
        redirect_uri = await self._redirect_uri(kind)
        client_secret = await self._client_secret(config)
        id_token = await self._client.exchange(
            discovery,
            config,
            client_secret=client_secret,
            code=code,
            redirect_uri=redirect_uri,
            code_verifier=attempt.code_verifier,
        )
        identity = await self._client.validate(discovery, config, id_token, nonce=attempt.nonce)
        handoff = secrets.token_urlsafe(32)
        async with no_tenant_transaction(self._engine) as conn:
            await conn.execute(
                _ISSUE_HANDOFF,
                {
                    "code_hash": _sha256(handoff),
                    "provider": kind,
                    "issuer": identity.issuer,
                    "subject": identity.subject,
                    "id": attempt.id,
                },
            )
        return f"{origins.ui_origins[0].rstrip('/')}{HANDOFF_PATH}#code={handoff}"

    async def _client_secret(self, config: ProviderConfig) -> str:
        try:
            value = await self._secrets.read_installation_secret(config.secret_handle)
        except ApiError:
            logger.warning("sign-in provider client secret could not be read from the vault")
            raise provider_error() from None
        secret = value.fields.get("api_key")
        if secret is None or not secret.get_secret_value():
            raise provider_error()
        return secret.get_secret_value()
