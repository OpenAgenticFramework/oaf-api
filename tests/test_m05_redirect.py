# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Which addresses Google takes as an OAuth redirect (OpenAgenticFramework#667). No database."""

import pytest

from oaf_api.m05_tools.oauth import redirect_accepted


@pytest.mark.parametrize(
    "origin",
    [
        "https://api.acme.com",
        "https://oaf.acme.co.uk:8443",
        "http://localhost:18000",
        "http://127.0.0.1:18000",
        "http://[::1]:18000",
    ],
)
def test_accepted(origin: str) -> None:
    assert redirect_accepted(origin) is True


@pytest.mark.parametrize(
    "origin",
    [
        "http://192.168.1.10:18000",
        "https://192.168.1.10",
        "https://203.0.113.7",
        "https://[2001:db8::1]",
        "http://api.acme.com",
        "https://buildhost",
        "https://buildhost.local",
        "https://oaf.lan",
        "https://oaf.home.arpa",
        "https://.com",
        "",
        "api.acme.com",
    ],
)
def test_refused(origin: str) -> None:
    assert redirect_accepted(origin) is False
