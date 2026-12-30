# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M6's ETag parsing: the draft revision and the robot in and out of an HTTP entity tag.

The tag is ``"<revision>-<robot>"``, ``<robot>`` the first 16 hex digits of SHA-256 of the
agent's ``avatar_seed``. ``If-Match`` reads only the revision (the whole tag, or a bare revision
from before the robot part); ``If-None-Match`` compares the whole tag.

Its own test, in the unit suite, because this is the one place where HTTP's spelling meets the
domain's integer and every failure mode is a string. The service takes an ``int | None`` and knows
nothing about quotes, ``W/`` or ``*``; what that ``None`` then means -- a write refused as a stale
draft -- is asserted against the database in ``tests/m06/test_agents.py``.
"""

import hashlib

import pytest

from oaf_api.m06_agents.routes import _etag, _revision, _unchanged
from oaf_api.m06_agents.types import Agent

SEED = "rbt_" + "7" * 16
OTHER = "rbt_" + "8" * 16
ROBOT = hashlib.sha256(SEED.encode()).hexdigest()[:16]


def _agent(revision: int, seed: str = SEED) -> Agent:
    """Only what the tag reads: the revision and the seed."""
    return Agent.model_construct(revision=revision, avatar_seed=seed)


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ('"7"', 7),
        ("7", 7),  # a bare number: every client sends one eventually
        ('W/"7"', 7),
        ('  "7"  ', 7),
        ("1", 1),
        ('"9223372036854775807"', 9223372036854775807),
        (f'"7-{ROBOT}"', 7),  # the tag sent back whole
        (f'W/"7-{ROBOT}"', 7),
        (f"7-{ROBOT}", 7),
        ('"7-0"', 7),  # any robot part: If-Match never compares it
        (f'"7-{ROBOT.upper()}"', 7),  # in either case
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
        '"7-"',
        '"7-xyz"',  # not hex
        '"7-' + "a" * 17 + '"',  # longer than a robot part
        f'"7-{ROBOT}-0"',  # M8's three parts are not an agent's tag
        f'"-{ROBOT}"',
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
        assert _revision(_etag(_agent(revision))) == revision
        assert _etag(_agent(revision)) == f'"{revision}-{ROBOT}"'


def test_the_robot_part_is_the_seeds_digest_and_moves_with_the_robot_only() -> None:
    """The grammar a client (and oaf-ui's fake) copies, and a robot change alone moving the tag."""
    assert _etag(_agent(3)) == f'"3-{ROBOT}"'
    assert _etag(_agent(3, OTHER)) != _etag(_agent(3))
    assert _revision(_etag(_agent(3, OTHER))) == _revision(_etag(_agent(3))) == 3


def test_if_none_match_names_the_whole_tag() -> None:
    """A 304 only for the same revision **and** the same robot: a page polling behind a 304 sees a
    robot change, which moves no revision. A bare revision (a tag from before the robot part) or
    anything unparsable never matches, so it reads the agent again."""
    agent = _agent(3)
    assert _unchanged(_etag(agent), agent)
    assert _unchanged(f"W/{_etag(agent)}", agent)
    assert _unchanged(f"  {_etag(agent)} ", agent)
    assert not _unchanged(_etag(_agent(3, OTHER)), agent)
    assert not _unchanged(_etag(_agent(2)), agent)
    for header in (None, '"3"', "3", "*", "", f"3-{ROBOT}"):
        assert not _unchanged(header, agent)
