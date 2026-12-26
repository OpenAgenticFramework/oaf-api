# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``client_address``: the opt-in trusted-proxy resolution in front of M12's address limits.

The first test is the one that matters: with no trusted proxies configured the forwarded header
must never be *read*, not merely be discarded after reading. A read-then-discard implementation
returns the same value and would pass an assertion on the return value alone.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from ipaddress import IPv4Network, IPv6Network, ip_network
from typing import Any

import pytest

from oaf_api.m12_outside_doors.client_address import client_address, forwarded_client


class Tripwire(dict):  # type: ignore[type-arg]
    """A headers object that fails the test if anything reads it."""

    def get(self, *a: Any, **k: Any) -> Any:
        raise AssertionError("header read with the setting off")

    def getlist(self, *a: Any, **k: Any) -> Any:
        raise AssertionError("header read with the setting off")


class Headers:
    """Starlette's multi-valued header reads, enough of them for this helper."""

    def __init__(self, lines: Sequence[tuple[str, str]]) -> None:
        self._lines = [(name.lower(), value) for name, value in lines]

    def get(self, name: str, default: str | None = None) -> str | None:
        for key, value in self._lines:
            if key == name.lower():
                return value
        return default

    def getlist(self, name: str) -> list[str]:
        return [value for key, value in self._lines if key == name.lower()]


class Peer:
    def __init__(self, host: str) -> None:
        self.host = host


class FakeRequest:
    def __init__(self, peer: str | None, headers: Any) -> None:
        self.client = None if peer is None else Peer(peer)
        self.headers = headers


def _request(*, peer: str | None, headers: Any = None) -> Any:
    return FakeRequest(peer, Headers([]) if headers is None else headers)


def _forwarded(*values: str) -> Headers:
    return Headers([("x-forwarded-for", value) for value in values])


def _nets(*cidrs: str) -> tuple[IPv4Network | IPv6Network, ...]:
    return tuple(ip_network(c, strict=False) for c in cidrs)


def _control(trusted: tuple[IPv4Network | IPv6Network, ...]) -> None:
    """The control every fall-back test carries: the same peer with one good chain entry *is*
    resolved through it. Without this, a test asserting "falls back to the peer" passes just as
    well for an implementation that trusts nothing at all -- a range check that is vacuously
    false returns the peer for every input, which is what each of those tests expects."""
    request = _request(peer="10.0.0.9", headers=_forwarded("203.0.113.9"))
    assert client_address(request, trusted) == "203.0.113.9"


# --- Review Focus item 1 ---------------------------------------------------------------------


def test_with_no_trusted_proxies_the_forwarded_header_is_never_read() -> None:
    request = _request(peer="10.0.0.9", headers=Tripwire())
    assert client_address(request, ()) == "10.0.0.9"


def test_with_no_client_the_header_is_never_read_even_with_a_trusted_set() -> None:
    request = _request(peer=None, headers=Tripwire())
    assert client_address(request, _nets("10.0.0.0/8")) == "unknown"


def test_an_untrusted_peer_never_reads_the_header() -> None:
    request = _request(peer="203.0.113.7", headers=Tripwire())
    assert client_address(request, _nets("10.0.0.0/8")) == "203.0.113.7"


# --- the resolution itself -------------------------------------------------------------------


def test_a_trusted_peer_takes_the_one_chain_entry() -> None:
    request = _request(peer="10.0.0.9", headers=_forwarded("198.51.100.4"))
    assert client_address(request, _nets("10.0.0.0/8")) == "198.51.100.4"


def test_a_chain_of_three_with_two_trailing_trusted_takes_the_third_from_the_right() -> None:
    request = _request(peer="10.0.0.9", headers=_forwarded("198.51.100.4, 10.1.1.1, 10.2.2.2"))
    assert client_address(request, _nets("10.0.0.0/8")) == "198.51.100.4"


def test_every_entry_trusted_falls_back_to_the_peer() -> None:
    request = _request(peer="10.0.0.9", headers=_forwarded("10.1.1.1, 10.2.2.2"))
    assert client_address(request, _nets("10.0.0.0/8")) == "10.0.0.9"
    _control(_nets("10.0.0.0/8"))


def test_an_empty_header_falls_back_to_the_peer() -> None:
    request = _request(peer="10.0.0.9", headers=_forwarded("   "))
    assert client_address(request, _nets("10.0.0.0/8")) == "10.0.0.9"
    _control(_nets("10.0.0.0/8"))


def test_an_absent_header_falls_back_to_the_peer() -> None:
    request = _request(peer="10.0.0.9")
    assert client_address(request, _nets("10.0.0.0/8")) == "10.0.0.9"
    _control(_nets("10.0.0.0/8"))


# --- Review Focus item 2 ---------------------------------------------------------------------


def test_two_forwarded_for_header_lines_fall_back_to_the_peer() -> None:
    request = _request(
        peer="10.0.0.9",
        headers=Headers([("x-forwarded-for", "198.51.100.4"), ("x-forwarded-for", "203.0.113.7")]),
    )
    assert client_address(request, _nets("10.0.0.0/8")) == "10.0.0.9"
    _control(_nets("10.0.0.0/8"))


# --- Review Focus item 3 ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "entry",
    [
        "__proto__",
        "j" * 2048,
        "not an address",
        "1.2.3.4.5",
        "999.1.1.1",
        "10.0.0.0/8",
        "198.51.100.4:8080",
    ],
)
def test_an_entry_that_will_not_parse_falls_back_to_the_peer(entry: str) -> None:
    request = _request(peer="10.0.0.9", headers=_forwarded(entry))
    resolved = client_address(request, _nets("10.0.0.0/8"))
    assert resolved == "10.0.0.9"
    # The limiter's bucket map is an in-process dict: an unparsed key is unbounded growth.
    ipaddress.ip_address(resolved)
    _control(_nets("10.0.0.0/8"))


def test_a_junk_entry_behind_a_real_one_still_falls_back_to_the_peer() -> None:
    request = _request(peer="10.0.0.9", headers=_forwarded("198.51.100.4, __proto__"))
    resolved = client_address(request, _nets("10.0.0.0/8"))
    assert resolved == "10.0.0.9"
    ipaddress.ip_address(resolved)
    _control(_nets("10.0.0.0/8"))


# --- IPv6 ------------------------------------------------------------------------------------


def test_an_ipv6_peer_in_an_ipv6_range_takes_the_chain_entry() -> None:
    request = _request(peer="fd00::9", headers=_forwarded("2001:db8::4"))
    assert client_address(request, _nets("fd00::/8")) == "2001:db8::4"


def test_an_ipv6_bracket_port_form_entry_is_resolved() -> None:
    request = _request(peer="fd00::9", headers=_forwarded("[2001:db8::4]:443"))
    assert client_address(request, _nets("fd00::/8")) == "2001:db8::4"


def test_an_ipv6_peer_is_not_in_an_ipv4_range() -> None:
    request = _request(peer="fd00::9", headers=Tripwire())
    assert client_address(request, _nets("10.0.0.0/8")) == "fd00::9"


def test_a_peer_that_is_not_an_address_never_reads_the_header() -> None:
    # starlette's TestClient default peer: it parses as no address, so it is in no range.
    request = _request(peer="testclient", headers=Tripwire())
    assert client_address(request, _nets("10.0.0.0/8")) == "testclient"


# --- forwarded_client: for a record, where the proxy's own address would be a wrong answer -----


def test_forwarded_client_is_the_address_a_trusted_peer_named() -> None:
    request = _request(peer="10.0.0.9", headers=_forwarded("203.0.113.7"))
    assert forwarded_client(request, _nets("10.0.0.0/8")) == "203.0.113.7"


@pytest.mark.parametrize("peer", ["10.0.0.9", None])
def test_forwarded_client_reads_no_header_and_names_nobody_with_no_proxy_configured(
    peer: str | None,
) -> None:
    assert forwarded_client(_request(peer=peer, headers=Tripwire()), ()) is None


def test_forwarded_client_does_not_believe_or_name_an_untrusted_peer() -> None:
    request = _request(peer="192.0.2.4", headers=Tripwire())
    assert forwarded_client(request, _nets("10.0.0.0/8")) is None


@pytest.mark.parametrize(
    "lines",
    [(), ("10.0.0.7",), ("not-an-address",), ("203.0.113.7", "198.51.100.4")],
    ids=["absent", "only a proxy", "not an address", "two lines"],
)
def test_forwarded_client_is_unknown_where_client_address_falls_back_to_the_proxy(
    lines: tuple[str, ...],
) -> None:
    request = _request(peer="10.0.0.9", headers=_forwarded(*lines))
    trusted = _nets("10.0.0.0/8")
    assert client_address(request, trusted) == "10.0.0.9"
    assert forwarded_client(request, trusted) is None
