# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The gateway's forward to ``oaf-auth`` keeps no cookie between callers (oaf-api#610).

Measured on a LAN install over plain HTTP: the gateway's one forwarding client kept a cookie jar,
so every refresh cookie ``oaf-auth`` set was stored there, and a forwarded request that carried no
``Cookie`` header went upstream with the last one. A browser with no cookie that called
``refreshSession`` came back signed in as the last person to sign in; that person's next refresh
presented a superseded token, was refused ``auth.refresh_reused``, and their sign-in was closed --
the tester's "signed out about fifteen minutes in". A cookie-less ``logout`` revoked the same
family.

Plain HTTP on a non-loopback host is what makes the cookie reach the jar's way back out: it is not
``Secure`` there, and the forward is ``http://``. So the processes here run with that API origin,
on the deployment harness of ``test_enrolment_through_the_processes``.
"""

from pathlib import Path

import httpx

from tests.m17 import test_enrolment_through_the_processes as processes
from tests.m17.harness import RealM17Harness
from tests.m17.test_enrolment_through_the_processes import (
    GUARDED,
    Deployment,
    _first_admin_session,
    _refresh_cookie,
)

first_boot = processes.first_boot  # the same install: no user and no master key

LAN_API = "http://192.168.1.10:18000"


async def _post(d: Deployment, path: str, cookie: str | None) -> httpx.Response:
    """A guarded ``POST`` with exactly the cookie given, or none: never the client's own jar."""
    d.client.cookies.clear()
    headers = dict(GUARDED) if cookie is None else {**GUARDED, "Cookie": cookie}
    reply = await d.client.post(path, headers=headers)
    d.client.cookies.clear()
    assert reply.request.headers.get_list("cookie") == ([] if cookie is None else [cookie])
    return reply


def _age_supersession(h: RealM17Harness) -> None:
    """Move every supersession past the ten-second reuse grace (ADR 0009 point 2)."""
    h.su.execute(
        "UPDATE m01_identity.refresh_tokens SET superseded_at = superseded_at - interval '1 hour'"
        " WHERE superseded_at IS NOT NULL"
    )
    h.su.commit()


async def test_a_caller_with_no_cookie_gets_nobody_elses_session(
    first_boot: RealM17Harness, tmp_path: Path
) -> None:
    h = first_boot
    async with Deployment(h, tmp_path, api_public_origin=LAN_API) as d:
        _token, cookie = await _first_admin_session(h, d)
        # The plain-HTTP cookie, the one a jar would send back over http://.
        assert cookie.startswith("oaf_refresh="), cookie

        # (a) Somebody else, with no cookie at all, is refused: no session to refresh.
        stranger = await _post(d, "/v1/auth/refresh", None)
        assert stranger.status_code == 401, stranger.text
        assert stranger.json()["error"]["code"] == "auth.refresh_invalid"
        assert "set-cookie" not in stranger.headers

        # (b) The person who signed in still refreshes, after the grace a rotation by somebody
        # else would have left them: their token was never superseded.
        _age_supersession(h)
        mine = await _post(d, "/v1/auth/refresh", cookie)
        assert mine.status_code == 200, mine.text
        rotated = _refresh_cookie(mine)

        # (c) A logout with no cookie revokes nothing of theirs.
        logout = await _post(d, "/v1/auth/logout", None)
        assert logout.status_code == 204, logout.text
        again = await _post(d, "/v1/auth/refresh", rotated)
        assert again.status_code == 200, again.text


async def test_the_forward_client_holds_no_jar_however_it_was_given(
    first_boot: RealM17Harness, tmp_path: Path
) -> None:
    """The client the deployment harness assigns, like the one ``_proxy`` makes, keeps nothing."""
    h = first_boot
    async with Deployment(h, tmp_path, api_public_origin=LAN_API) as d:
        await _first_admin_session(h, d)
        forward = d.api.state.gateway._http
        assert forward is not None
        assert list(forward.cookies.jar) == []
