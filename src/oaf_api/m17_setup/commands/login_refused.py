# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A database login whose password Postgres refused, found in whatever wraps the driver's error,
so every ``oaf-admin`` command can say so in one line rather than a traceback or a misleading
"could not be written"."""

from __future__ import annotations

import re

__all__ = ["LoginRefused", "password_refused"]

_PASSWORD_REFUSED = re.compile(r'password authentication failed for user "([^"]+)"')


class LoginRefused(Exception):
    """Postgres refused ``login``'s password. Raised where the original error cannot travel (its
    statement parameters may hold a secret), so it carries the login name only."""

    def __init__(self, login: str) -> None:
        self.login = login
        super().__init__(login)


def password_refused(exc: BaseException) -> str | None:
    """The login whose password Postgres refused, if that is what ``exc`` (or what it wraps)
    says; ``None`` for any other failure, which keeps its own handling."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, LoginRefused):
            return current.login
        found = _PASSWORD_REFUSED.search(str(current))
        if found:
            return found.group(1)
        current = current.__cause__ or current.__context__
    return None
