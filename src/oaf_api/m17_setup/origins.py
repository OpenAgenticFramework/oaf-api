# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The origin grammar M17 records, and the two warnings ADR 0009 reads off a recorded pair.

**The grammar is here and in A35.** The database is the wall -- nothing reaches
``install_settings`` except through that definer -- and this is the early refusal, so a bad address
typed into the setup screen is a 400 naming the field rather than a database error. The two are
kept in step by ``tests/m17/test_origins.py``, which asserts the pattern text is the same in both
files and runs the same table of cases through each.

What it admits: lowercase ``http`` or ``https``, a host of letters, digits and hyphens with
optional dots, and an optional port in range. What it refuses, and why each matters:

* a path or a trailing slash (``https://ui.example.com/``) -- an ``Origin`` header never carries
  one, so a recorded copy with a path matches nothing;
* **anything around it**: a leading or trailing space, and a trailing newline, which is the one
  that is easy to get wrong (see ``is_origin``);
* no scheme (``ui.example.com``) and ``*`` -- ADR 0009 point 3: exact origins, never a wildcard;
* **uppercase** -- a browser sends the host lowercased. Folding the case here would be the quiet
  direction: the operator would see the address they typed, and CORS would compare it against a
  lowercased one and fail. Refusing while they are typing is the loud one.
* an IPv6 literal (``http://[::1]:8000``) and a trailing-dot FQDN, which are well formed and not
  admitted. Nothing in phase 1 reaches an install that way (the documented layouts are localhost
  and a name), so this is a limit rather than a decision; it is in the pull request's follow-ups.

**Why ``cross_site`` is decided here rather than in SQL.** It compares the registrable domain of
the API's origin with each UI origin's, and ADR 0009 leaves the source of the public-suffix list
unsettled. One rule in one place can be wrong in a way somebody can see and fix; the same rule
written twice is wrong in two places that drift. The rule here is the last two labels, which is
right for ``api.example.com`` against ``ui.example.com`` and wrong for a multi-label public suffix
such as ``foo.co.uk`` against ``bar.co.uk`` -- it would read those as one site. That error is in
the reassuring direction, so ``cross_site_ui`` in the process settings can **add** the warning and
never remove it: an operator on such a pair records the classification ADR 0009 point 3 says is
theirs to record, and the derived rule can only agree with them.
"""

import re
from collections.abc import Sequence
from typing import Literal

from oaf_kernel.errors import ApiError

# One origin, unanchored. The same text, character for character, as ``ORIGIN`` in
# ``m17_setup/migrations/versions/0001_setup.py``.
ORIGIN_PATTERN = (
    r"https?://[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*"
    r"(:([1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?"
)
MAX_ORIGIN_LENGTH = 300
MAX_UI_ORIGINS = 32

_ORIGIN = re.compile(ORIGIN_PATTERN)

OriginWarning = Literal["cross_site", "not_https"]


def is_origin(value: str) -> bool:
    """Whether ``value`` is an origin this installation will record.

    ``fullmatch``, not ``match`` with an anchored pattern: Python's ``$`` also matches **before a
    final newline**, so ``"https://ui.example.com\n"`` passed an anchored ``match`` while A35's
    own check refused it -- the two halves disagreeing in the admitting direction, which is the
    one that matters. The pattern text is shared with A35 and carries no anchors of its own for
    the same reason: one of the two engines would have had to be trusted to mean the same thing
    by them.
    """
    return len(value) <= MAX_ORIGIN_LENGTH and _ORIGIN.fullmatch(value) is not None


def check_origins(api_public_origin: str, ui_origins: Sequence[str]) -> None:
    """Refuse a pair this installation will not record, with the code its caller reports.

    One check for every writer: the setup screen, the operator's settings and
    ``oaf-admin set-origins``.
    """
    if len(ui_origins) > MAX_UI_ORIGINS:
        raise ApiError(
            "request.validation",
            status=400,
            details={"field": "ui_origins", "max": MAX_UI_ORIGINS},
        )
    if not all(is_origin(value) for value in (api_public_origin, *ui_origins)):
        raise ApiError("setup.origin_invalid", status=400)


def _host(origin: str) -> str:
    """The host of an origin, without its scheme or port."""
    return origin.partition("://")[2].partition(":")[0]


def site(origin: str) -> str:
    """The part of an origin's host two origins must share to be the same site.

    The last two labels, or the whole host when it has fewer -- ``localhost`` is its own site, so
    the documented local layout is same-site, as ADR 0009 point 11 says it is.
    """
    labels = _host(origin).split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else labels[0]


def warnings_for(
    api_public_origin: str, ui_origins: list[str], *, cross_site_recorded: bool = False
) -> list[OriginWarning]:
    """The standing warnings of this layout, in a fixed order.

    ``not_https`` if **any** recorded origin is plain HTTP -- the API's own included, because the
    refresh cookie's ``Secure`` is decided from that one (ADR 0009 point 5). ``cross_site`` if any
    UI origin is a different site from the API's, or if the operator recorded that it is.
    """
    found: list[OriginWarning] = []
    everything = [api_public_origin, *ui_origins]
    if cross_site_recorded or any(
        site(ui) != site(api_public_origin) for ui in ui_origins if ui and api_public_origin
    ):
        found.append("cross_site")
    if any(o.startswith("http://") for o in everything if o):
        found.append("not_https")
    return found
