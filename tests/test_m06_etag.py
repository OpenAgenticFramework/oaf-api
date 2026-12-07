# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's ETag parsing: the draft revision in and out of an HTTP entity tag.

Its own test, in the unit suite, because this is the one place where HTTP's spelling meets the
domain's integer and every failure mode is a string. The service takes an ``int | None`` and knows
nothing about quotes, ``W/`` or ``*``; what that ``None`` then means -- a write refused as a stale
draft -- is asserted against the database in ``tests/m06/test_agents.py``.
"""

import pytest

from oaf_api.m06_agents.routes import _etag, _revision


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ('"7"', 7),
        ("7", 7),  # a bare number: every client sends one eventually
        ('W/"7"', 7),
        ('  "7"  ', 7),
        ("1", 1),
        ('"9223372036854775807"', 9223372036854775807),
    ],
)
def test_a_revision_is_read_out_of_every_form_a_client_sends(header: str, expected: int) -> None:
    assert _revision(header) == expected


@pytest.mark.parametrize(
    "header",
    [
        None,  # absent
        "*",  # valid HTTP, and exactly the thing this header exists to prevent
        '"*"',
        "",
        '""',
        '"abc"',
        '"7x"',
        '"-1"',
        '"7", "8"',  # a list: which revision did the caller mean?
        '"7.5"',
        'W/"abc"',
        '"' + "9" * 25 + '"',  # longer than any revision can be
    ],
)
def test_anything_that_names_no_single_revision_reads_as_none(header: str | None) -> None:
    """``None`` is what the service refuses as ``agent.stale_draft``.

    ``*`` is the one worth saying out loud: it is well-formed HTTP meaning "whatever is there now",
    which is the overwrite the precondition exists to stop. Honouring it would make ``If-Match``
    optional for any client that sent it.
    """
    assert _revision(header) is None


def test_the_tag_written_is_a_tag_that_reads_back() -> None:
    """The round trip, so the header this module writes is one it would accept: a response whose
    ETag its own ``If-Match`` could not parse would refuse every write a client made from it."""
    for revision in (1, 2, 99, 2**31, 9223372036854775807):
        assert _revision(_etag(revision)) == revision
        assert _etag(revision) == f'"{revision}"'
