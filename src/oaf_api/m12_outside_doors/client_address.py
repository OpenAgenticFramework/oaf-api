# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The client address M12's address-keyed limits count under, resolved through trusted proxies.

M12 section 2a point 5 counts an unauthenticated request toward "its client address", and the
webhook ingress (P2-G6) does the same with its own allowance. Both read the transport peer, which
is the right answer until a reverse proxy is put in front of the API: then every request appears to
come from the proxy, the whole install shares one 60-a-minute allowance, and one caller downloading
files through a credential-less signed link can refuse every sign-in page on the install.

``client_address`` is the one place that answers the question, and it is **off unless an operator
turns it on**. The check order is the security argument, so it is spelled out here:

1. No transport peer at all -> ``"unknown"``; the header is not read.
2. No trusted networks configured -> the peer; the header is not read.
3. The peer is not in a trusted network -> the peer; the header is not read.
4. Only now is ``X-Forwarded-For`` read.

Steps 2 and 3 come before the first header access on purpose. A forged header reaching an install
with the setting unset must be ignored entirely rather than read and discarded: the two are
indistinguishable from the outside, and only the first stays true when somebody later moves the
read for an unrelated reason.

The chain is walked **right to left**, discarding trailing entries that are themselves trusted and
taking the first that is not -- nginx's ``real_ip_recursive on`` semantics, so an operator names
their proxy networks and never counts hops. It falls back to the peer when every entry is trusted,
when any entry does not parse, or when the request carries more than one ``X-Forwarded-For`` line
(the split-chain trick; the gateway applies the same "exactly one" rule to ``Origin`` and
``X-OAF-Auth``).

**The returned value always parses as an IP address, or is the peer the transport reported.** The
unauthenticated limiter's bucket map is an in-process dict keyed on this string, so returning
attacker-controlled free text would be unbounded memory growth -- the one way this could be worse
than the fault it fixes.

RFC 7239 ``Forwarded:`` is **deliberately not parsed.** Only ``X-Forwarded-For`` is read. That is
not an oversight: two header families naming the same thing is a second way to disagree, and the
proxy this ships with writes the one that is read here. Adding it would mean deciding which wins.
"""

from collections.abc import Sequence
from ipaddress import IPv4Network, IPv6Network, ip_address
from typing import Any, Protocol

FORWARDED_FOR = "x-forwarded-for"

TrustedNetworks = Sequence[IPv4Network | IPv6Network]


class _HasHeaders(Protocol):
    """What this helper needs of a request: the transport peer and multi-valued header reads. A
    protocol rather than ``starlette.requests.Request`` so the tests can hand it a headers object
    that fails on any read."""

    @property
    def client(self) -> Any: ...

    @property
    def headers(self) -> Any: ...


def _trusted(value: str, trusted: TrustedNetworks) -> bool:
    """Whether ``value`` is an address inside one of ``trusted``. An address that does not parse
    is never trusted, so a peer Starlette reports as a name (the test client's ``testclient``, a
    Unix socket) is returned as it stands instead of resolving a header."""
    try:
        address = ip_address(value)
    except ValueError:
        return False
    return any(address in network for network in trusted)


def _entry(value: str) -> str | None:
    """One chain entry as a bare address, or ``None`` if it is not one.

    ``[2001:db8::4]:443`` and ``198.51.100.4`` are both written by real proxies; a bare
    ``198.51.100.4:8080`` is not, and is refused rather than guessed at, because stripping a colon
    from an IPv6 address would silently mangle it."""
    text = value.strip()
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    try:
        return str(ip_address(text))
    except ValueError:
        return None


def client_address(request: _HasHeaders, trusted: TrustedNetworks) -> str:
    """The address this request is counted under. See the module docstring for the check order."""
    peer: str | None = request.client.host if request.client is not None else None
    if peer is None:
        return "unknown"
    if not trusted:
        return peer
    if not _trusted(peer, trusted):
        return peer
    lines = request.headers.getlist(FORWARDED_FOR)
    if len(lines) != 1:
        # No line to read, or the split-chain trick: two lines are two answers to one question.
        return peer
    entries = [part for part in lines[0].split(",") if part.strip()]
    for part in reversed(entries):
        address = _entry(part)
        if address is None:
            # An entry that is not an address makes the whole chain unreadable, and it must never
            # become a limiter key.
            return peer
        if not _trusted(address, trusted):
            return address
    return peer


def forwarded_client(request: _HasHeaders, trusted: TrustedNetworks) -> str | None:
    """The client a trusted proxy named, or ``None`` when nobody did.

    For a process only ever reached through a proxy (``oaf-auth``, behind the gateway), and for a
    record rather than a limit. ``client_address`` always answers something to count under, so
    where it cannot tell it answers the proxy's own address; in a log that would read as the
    client. So an address counts here only when a trusted peer forwarded it and it is not itself a
    trusted proxy's."""
    peer = request.client.host if request.client is not None else None
    if peer is None or not _trusted(peer, trusted):
        return None
    address = client_address(request, trusted)
    return None if _trusted(address, trusted) else address
