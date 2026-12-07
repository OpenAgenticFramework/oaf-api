# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The write-time digest check both of M18's read paths share, without a database (oaf-api#497).

``tests/m18/test_routes.py`` plants a wrong digest on a real row and drives the real link; these
pin the two pieces that decide the question, which no database is needed to show: which reads can
be compared with the row's digest at all (``whole_file``), and that the last piece is held back
until the hash matches (``digest_checked``), so a caller reading to the end is never handed a
complete body that failed.
"""

import hashlib
from collections.abc import AsyncIterator

import pytest
from oaf_kernel.errors import ApiError

from oaf_api.m18_files.service import digest_checked, whole_file

PIECES = [b"one-", b"two-", b"three"]
WHOLE = b"".join(PIECES)
DIGEST = hashlib.sha256(WHOLE).hexdigest()
WRONG = "0" * 64


async def _pieces(pieces: list[bytes]) -> AsyncIterator[bytes]:
    for piece in pieces:
        yield piece


async def _drain(stream: AsyncIterator[bytes]) -> bytes:
    return b"".join([c async for c in stream])


@pytest.mark.parametrize(
    ("size", "byte_range", "expected"),
    [
        (20, None, True),  # no range: every byte
        (20, (0, 19), True),  # byte 0 to the last byte
        (20, (0, 99), True),  # past the end is still every byte
        (20, (0, 18), False),  # one byte short of the end
        (20, (1, 19), False),  # one byte in from the start
        (20, (5, 9), False),
        (0, None, True),  # an empty file
        (0, (0, 0), True),
    ],
)
def test_only_a_read_of_every_byte_can_be_compared_with_the_digest(
    size: int, byte_range: tuple[int, int] | None, expected: bool
) -> None:
    assert whole_file(size, byte_range) is expected


async def test_a_matching_digest_passes_every_piece_through_in_order() -> None:
    assert await _drain(digest_checked(_pieces(PIECES), DIGEST)) == WHOLE


async def test_an_empty_file_is_checked_against_the_digest_of_no_bytes() -> None:
    empty = hashlib.sha256(b"").hexdigest()
    assert await _drain(digest_checked(_pieces([b""]), empty)) == b""
    assert await _drain(digest_checked(_pieces([]), empty)) == b""


async def test_a_wrong_digest_refuses_and_holds_the_last_piece_back() -> None:
    seen: list[bytes] = []
    with pytest.raises(ApiError) as raised:
        async for piece in digest_checked(_pieces(PIECES), WRONG):
            seen.append(piece)
    assert raised.value.code == "file.integrity_failed"
    # The earlier pieces streamed, as any streamed body must; the last one never left.
    assert seen == PIECES[:-1]
    assert b"".join(seen) != WHOLE


async def test_one_piece_and_a_wrong_digest_yields_nothing_at_all() -> None:
    """A file that fits in one segment -- the common case -- fails before a byte is written, so
    the route answers an error rather than a truncated 200."""
    seen: list[bytes] = []
    with pytest.raises(ApiError) as raised:
        async for piece in digest_checked(_pieces([WHOLE]), WRONG):
            seen.append(piece)
    assert raised.value.code == "file.integrity_failed"
    assert seen == []


async def test_a_row_with_no_digest_is_refused_rather_than_served_unchecked() -> None:
    with pytest.raises(ApiError) as raised:
        await _drain(digest_checked(_pieces(PIECES), None))
    assert raised.value.code == "file.integrity_failed"
