# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``FakeEgressProxy``: ``M10.proxy_fetch`` for M4's key tests, in memory.

**Why this exists and what it does not prove.** The egress proxy lives in ``oaf-runner`` (M10 Task
16, ``oaf-runner#18``) and the kernel ships **no fake for M10**: ``oaf_kernel.contracts.m10_runner``
has the types and the internal declaration and nothing to run. ``oaf-api`` does not depend on
``oaf-runner``, so the real proxy cannot be reached from this suite at all. So the address rules
below are a *re-statement* of M10 section 2's phase 1 rules, written here, and they are **not**
evidence about M10: a fault in oaf-runner's own reading of those rules is invisible from here, and
a fault in this file's is too.

What this double does prove is M4's half, which is all M4 has:

* that **every** key test and model listing goes through ``proxy_fetch`` and nothing opens a socket
  of its own (R18) — a path that skipped it would get no answer at all;
* that the key is in ``injected_headers`` and never in ``headers`` (M10 rule 2), asserted directly
  in ``tests/m04/test_key_test_requests.py`` from the requests recorded here;
* that ``egress.unreachable`` becomes one ``provider.unreachable`` with no details, for a refused
  address and an unreachable target alike (Ruling 4);
* that nothing is read from M3 or stored anywhere for a target the proxy refuses.

Recorded as a follow-up on oaf-api#17: an ``oaf_kernel.fakes.m10_runner`` would let every caller of
``proxy_fetch`` share one reading of these rules instead of each writing its own.

**The scripted outcome is per provider, not per URL** (contract M04 section 6's
``set_key_test_outcome``). Two providers of one tenant can share a kind, an address and a key and
must still answer differently, so the outcome is keyed on the provider — which is why M4's port
carries the target (see ``src/oaf_api/m04_providers/egress.py``).
"""

import base64
import ipaddress
import json
from dataclasses import dataclass
from urllib.parse import urlsplit

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m10_runner import (
    EGRESS_UNREACHABLE,
    OutboundRequest,
    OutboundResponse,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.fakes.m04_providers import FIXTURE_MODELS
from oaf_kernel.providers.types import ProviderKind

from oaf_api.m04_providers.egress import KeyTestTarget

# The codes ``set_key_test_outcome`` may script, as the contract's section 6 control defines them.
KEY_TEST_ERRORS = frozenset({"provider.key_rejected", "provider.unreachable"})
# The platform's own default provider addresses. A provider that names no ``base_url`` is addressed
# at its kind's default, and there is no DNS in a test, so these four resolve to public addresses.
# Written out rather than derived from the module under test: a change to a default address should
# fail this suite and be looked at, not followed silently.
DEFAULT_HOSTS: dict[str, str] = {
    "api.openai.com": "20.1.2.3",
    "api.anthropic.com": "20.1.2.4",
    "openrouter.ai": "20.1.2.5",
    "generativelanguage.googleapis.com": "20.1.2.6",
}

type _Address = ipaddress.IPv4Address | ipaddress.IPv6Address


def _inet_aton(host: str) -> ipaddress.IPv4Address | None:
    """``socket.inet_aton``'s reading of ``host``: one to four dot-separated numbers, each decimal,
    octal (leading ``0``) or hex (``0x``), the last filling the rest of the address. So ``127.1``,
    ``0177.0.0.1``, ``0x7f.0.0.1`` and ``2130706433`` are all 127.0.0.1."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    numbers: list[int] = []
    for part in parts:
        try:
            if part.lower().startswith("0x"):
                numbers.append(int(part[2:] or "0", 16))
            elif len(part) > 1 and part.startswith("0"):
                numbers.append(int(part, 8))
            else:
                numbers.append(int(part, 10))
        except ValueError:
            return None
    *head, last = numbers
    if any(n > 255 for n in head) or last >= 256 ** (5 - len(numbers)) or last < 0:
        return None
    value = last
    for position, n in enumerate(head):
        value |= n << (8 * (3 - position))
    return ipaddress.IPv4Address(value)


def _literal(host: str) -> _Address | None:
    """``host`` as an address, normalised: an IPv4 in any ``inet_aton`` spelling, an IPv6 with its
    ``::ffff:a.b.c.d`` mapped form and its ``::a.b.c.d`` compatible form unwrapped to the IPv4."""
    if ":" in host:
        try:
            v6 = ipaddress.IPv6Address(host)
        except ValueError:
            return None
        if v6.ipv4_mapped is not None:
            return v6.ipv4_mapped
        if int(v6) >> 32 == 0 and int(v6) > 1:  # ::a.b.c.d (neither :: nor ::1)
            return ipaddress.IPv4Address(int(v6) & 0xFFFFFFFF)
        return v6
    return _inet_aton(host)


def _refused(address: _Address) -> bool:
    """Loopback, unspecified, link-local (169.254/16 including 169.254.169.254, fe80::/10),
    private (10/8, 172.16/12, 192.168/16), CGNAT 100.64/10, ULA fc00::/7 (fd00:ec2::254 included):
    any address that is not global."""
    return not address.is_global


def _split_host(base_url: str) -> tuple[str, int]:
    parts = urlsplit(base_url)
    host = (parts.hostname or "").lower().removesuffix(".")
    port = parts.port or {"http": 80, "https": 443}.get(parts.scheme, 0)
    return host, port


def _allow_key(url: str) -> tuple[str, int]:
    """What the operator's allowlist keys on: the normalised host, and the port."""
    host, port = _split_host(url)
    literal = _literal(host)
    return (host if literal is None else str(literal)), port


def listing_body(kind: ProviderKind, names: tuple[str, ...]) -> bytes:
    """A model listing in the shape each kind really answers with (glue M04 ruling 4).

    Returned **base64-encoded**: ``OutboundResponse.body`` is a ``Base64Bytes``, so what is handed
    to the model is the encoding and what a caller reads back off it is the bytes.
    """
    if kind == "gemini":
        payload: dict[str, object] = {"models": [{"name": f"models/{n}"} for n in names]}
    elif kind == "ollama":
        payload = {"models": [{"name": n, "model": n} for n in names]}
    else:
        payload = {"object": "list", "data": [{"id": n, "object": "model"} for n in names]}
    return base64.b64encode(json.dumps(payload).encode())


@dataclass(frozen=True)
class Sent:
    """One request the proxy was handed, for a test that asserts on what M4 sends."""

    tenant_id: str
    target: KeyTestTarget
    request: OutboundRequest

    @property
    def carries_a_credential(self) -> bool:
        return bool(self.request.injected_headers)


class FakeEgressProxy:
    """``KeyTestFetch`` over the M10 phase 1 address rules, an allowlist and a resolver."""

    def __init__(self) -> None:
        self.sent: list[Sent] = []
        self._allowed: set[tuple[str, int]] = set()
        self._dns: dict[str, tuple[str, ...]] = {
            host: (address,) for host, address in DEFAULT_HOSTS.items()
        }
        # (tenant, provider id or name) -> the code its key tests answer; None makes them pass.
        self._outcomes: dict[tuple[str, str], str | None] = {}
        # (tenant, provider id or name) -> an arbitrary (status, base64 body); see set_raw_answer.
        self._raw: dict[tuple[str, str], tuple[int, bytes]] = {}

    # --- the controls the suite drives -----------------------------------------------------------

    def allow_egress(self, base_url: str) -> None:
        self._allowed.add(_allow_key(base_url))

    def revoke_egress(self, base_url: str) -> None:
        self._allowed.discard(_allow_key(base_url))

    def resolve(self, name: str, *addresses: str) -> None:
        self._dns[name.lower()] = addresses

    def set_outcome(self, tenant_id: str, provider: str, error_code: str | None) -> None:
        if error_code is not None and error_code not in KEY_TEST_ERRORS:
            raise ValueError(f"a key test cannot fail with {error_code!r}")
        self._outcomes[(tenant_id, provider)] = error_code

    def set_raw_answer(self, tenant_id: str, provider: str, status: int, body: bytes) -> None:
        """An arbitrary upstream answer for this provider: a status, and an un-encoded body.

        Not part of the contract's section 6 control, which scripts only the two outcomes a key
        test can have. This is for ``tests/m04``'s own tests of what M4 does with an answer the
        contract does not describe -- a 500, or a 200 whose body is not a listing -- because those
        decide whether a working catalogue is overwritten or kept.
        """
        self._raw[(tenant_id, provider)] = (status, base64.b64encode(body))

    # --- KeyTestFetch -----------------------------------------------------------------------------

    async def fetch(
        self, ctx: TenantContext, target: KeyTestTarget, request: OutboundRequest
    ) -> OutboundResponse:
        self.sent.append(Sent(tenant_id=ctx.tenant_id, target=target, request=request))
        self._check_address(request.url)
        error = self._outcome(ctx.tenant_id, target)
        if error == "provider.unreachable":
            # The callee's one answer for a refusal and a failure alike, with no details (R18).
            raise ApiError(EGRESS_UNREACHABLE, status=502)
        if error == "provider.key_rejected":
            return OutboundResponse(status=401, headers={"content-type": "application/json"})
        raw = self._raw_answer(ctx.tenant_id, target)
        if raw is not None:
            status, body = raw
            return OutboundResponse(
                status=status, headers={"content-type": "application/json"}, body=body
            )
        if target.kind == "ollama" and urlsplit(request.url).path.endswith("/api/show"):
            return self._ollama_show(target.kind, request)
        names = tuple(m.model_name for m in FIXTURE_MODELS[target.kind])
        return OutboundResponse(
            status=200,
            headers={"content-type": "application/json"},
            body=listing_body(target.kind, names),
        )

    @staticmethod
    def _ollama_show(kind: ProviderKind, request: OutboundRequest) -> OutboundResponse:
        """``/api/show`` for a fixture model, carrying only the field M4 reads, in the shape Ollama
        0.35 answers (``tests/m04/ollama_capture.json``): what the fixture says the model is."""
        name = json.loads(request.body or b"{}").get("model")
        found = {m.model_name: m for m in FIXTURE_MODELS[kind]}.get(name)
        if found is None:
            body = {"error": f"model '{name}' not found"}
            return OutboundResponse(status=404, body=base64.b64encode(json.dumps(body).encode()))
        capabilities = ["embedding"] if found.capabilities.embeddings else ["completion"]
        if found.capabilities.tools:
            capabilities.append("tools")
        return OutboundResponse(
            status=200,
            headers={"content-type": "application/json"},
            body=base64.b64encode(json.dumps({"capabilities": capabilities}).encode()),
        )

    def _raw_answer(self, tenant_id: str, target: KeyTestTarget) -> tuple[int, bytes] | None:
        if target.provider_id is not None and (tenant_id, target.provider_id) in self._raw:
            return self._raw[(tenant_id, target.provider_id)]
        return self._raw.get((tenant_id, target.name))

    def _outcome(self, tenant_id: str, target: KeyTestTarget) -> str | None:
        """The outcome set for the provider's id, else for its name.

        An outcome set for an id -- a pass included -- wins over one set for the name, which is
        what lets the suite give two same-named providers different answers.
        """
        if target.provider_id is not None:
            by_id = (tenant_id, target.provider_id)
            if by_id in self._outcomes:
                return self._outcomes[by_id]
        return self._outcomes.get((tenant_id, target.name))

    def _check_address(self, url: str) -> None:
        """M10 section 2's phase 1 address rules, in the order the contract puts them.

        1. ``localhost`` and the ``.local`` / ``.internal`` suffixes are platform-internal shapes
           and are refused **before the allowlist is read**, whatever an entry says.
        2. The host is read as an address first, in every ``inet_aton`` and IPv4-in-IPv6 spelling,
           so a spelling of a refused address cannot be looked up as a name instead.
        3. Loopback, link-local, metadata (not all of which are link-local), unspecified and
           multicast are refused next, again before the allowlist: an entry lifts **only** the
           private-address refusal.
        4. A private address, or a name every answer of which is private, passes only with an
           operator entry for that exact host and port.
        5. A name with no answer does not resolve and is unreachable -- unless an operator entry
           names it, which is the ``ollama.lan`` case: the operator has said where it is, and a
           test has no DNS to confirm it with.

        Every refusal and every failure is the one ``egress.unreachable`` (R18).
        """
        host, _ = _split_host(url)
        if host == "localhost" or host.endswith((".local", ".internal")):
            raise ApiError(EGRESS_UNREACHABLE, status=502)
        allowlisted = _allow_key(url) in self._allowed
        literal = _literal(host)
        if literal is not None:
            addresses: list[_Address] = [literal]
        else:
            answers = [_literal(a) for a in self._dns.get(host, ())]
            if not answers or None in answers:
                if allowlisted:
                    return
                raise ApiError(EGRESS_UNREACHABLE, status=502)
            addresses = [a for a in answers if a is not None]
        if any(not _private(a) and _refused(a) for a in addresses):
            raise ApiError(EGRESS_UNREACHABLE, status=502)  # no entry can lift these
        if all(not _refused(a) for a in addresses):
            return
        if allowlisted:
            return  # private, and the operator said so
        raise ApiError(EGRESS_UNREACHABLE, status=502)


_PRIVATE = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fc00::/7"),
)
# Not every metadata address is link-local, so they are listed: no entry may admit one.
_METADATA = (
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
)


def _private(address: _Address) -> bool:
    """Whether an allowlist entry could admit this address at all (M10's ``_ADMITTABLE``)."""
    if address in _METADATA:
        return False
    return any(address in network for network in _PRIVATE if network.version == address.version)
