# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An HTTP client that never keeps a cookie (oaf-api#610).

An ``httpx`` client keeps a cookie jar by default. Every ``Set-Cookie`` it receives goes into the
jar, and the jar's cookies go out on any later request that carries no ``Cookie`` header of its
own. On a client shared by every request a process makes, that is one jar for every caller.

The gateway's forward to ``oaf-auth`` was such a client. It kept each refresh cookie ``oaf-auth``
set, and a refresh sent with no cookie at all went upstream with the last one: the caller came
back signed in as the last person to sign in, and that person's next refresh was refused as a
reuse, which closed their sign-in. Measured on a plain-HTTP install, where the cookie is not
``Secure`` and so is sent upstream over ``http://``.

A process-wide client therefore holds no jar. The only cookies that leave are the ones the
request carried in its own headers.
"""

from http.cookiejar import Cookie, CookieJar
from typing import Any

import httpx


class _RefusingJar(CookieJar):
    """A jar that stores nothing, so it has nothing to send."""

    def set_cookie(self, cookie: Cookie) -> None:
        return None

    def set_cookie_if_ok(self, cookie: Cookie, request: Any) -> None:
        return None

    def extract_cookies(self, response: Any, request: Any) -> None:
        return None


def cookieless(client: httpx.AsyncClient) -> httpx.AsyncClient:
    """``client`` with its jar replaced by one that refuses every cookie; the same object."""
    # The jar itself, not ``httpx.Cookies(jar)``: the setter wraps what it is given in
    # ``httpx.Cookies``, and wrapping a ``Cookies`` copies it into a fresh, ordinary jar.
    client.cookies = _RefusingJar()
    return client


def cookieless_client(**kwargs: Any) -> httpx.AsyncClient:
    """``httpx.AsyncClient(**kwargs)`` that never keeps a cookie."""
    return cookieless(httpx.AsyncClient(**kwargs))
