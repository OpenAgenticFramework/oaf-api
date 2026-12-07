# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Paging at the maximum page size, where the over-fetch cannot happen.

``_page`` normally decides "is there another page" by asking the definer for one row more than the
caller wanted. At the largest page the kernel allows that request cannot be answered: both definers
clamp with ``LIMIT LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200)`` and ``MAX_LIMIT`` is the same
200, so asking for 201 returns 200 whether or not a 201st row exists.

The failure that makes this worth a test of its own is silent: a full page at the cap would be
reported as the last page, and every row after it would be unreachable with no error anywhere. No
database is needed to show it, and a database test would need two hundred and one workspaces to.
"""

from typing import Any

from oaf_kernel.pagination import MAX_LIMIT, PageParams

from oaf_api.m02_tenancy.service import DEFINER_PAGE_CAP, _page


class _Row:
    def __init__(self, n: int) -> None:
        self.id = n


def _rows(count: int) -> list[Any]:
    return [_Row(n) for n in range(count)]


def test_the_definer_cap_and_the_api_cap_are_the_same_number() -> None:
    """Half the premise: the constant here matches the kernel's page limit.

    This one compares two numbers in Python and is worth exactly that much. The other half -- that
    the **database** really clamps where this says it does -- is the test below, which reads the
    definer out of the catalogue. Separated on purpose: a constant agreeing with another constant
    is what this file would otherwise have offered as proof of a claim about SQL.
    """
    assert DEFINER_PAGE_CAP == MAX_LIMIT


async def test_the_database_really_clamps_where_the_constant_says(harness: Any) -> None:
    """The other half, read from the catalogue rather than from a comment.

    ``_page``'s special case exists only because both paging definers clamp their ``LIMIT`` at
    ``DEFINER_PAGE_CAP``. If a later migration raises or removes that clamp, the special case
    starts handing out a cursor for a page that genuinely was the last one -- harmless -- and, more
    to the point, the reason written next to it stops being true. This fails on that day.
    """
    for function in ("list_buyer_tenants", "list_workspaces_for_operator"):
        body = await harness.definer_clamp(function)
        expected = f"LIMIT LEAST(GREATEST(COALESCE(p_limit, 50), 1), {DEFINER_PAGE_CAP})"
        assert expected in " ".join(body.split()), (function, body)


def test_a_full_page_below_the_cap_uses_the_over_fetched_row() -> None:
    page = _page(_rows(11), PageParams(limit=10), lambda r: r.id)
    assert (len(page.items), page.next_cursor) == (10, "9")
    page = _page(_rows(10), PageParams(limit=10), lambda r: r.id)
    assert (len(page.items), page.next_cursor) == (10, None)
    page = _page(_rows(3), PageParams(limit=10), lambda r: r.id)
    assert (len(page.items), page.next_cursor) == (3, None)


def test_a_full_page_at_the_cap_still_offers_a_cursor() -> None:
    """The case the over-fetch cannot answer.

    ``_page`` sees exactly ``limit`` rows and cannot tell a list of precisely that length from one
    with more to come, because the definer clamped the request. It offers a cursor, so the caller
    reads one extra empty page instead of silently losing every row after the first.
    """
    page = _page(_rows(MAX_LIMIT), PageParams(limit=MAX_LIMIT), lambda r: r.id)
    assert len(page.items) == MAX_LIMIT
    assert page.next_cursor == str(MAX_LIMIT - 1), (
        "a full page at the cap reported itself as the last one"
    )
