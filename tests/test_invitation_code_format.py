# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The invitation code's format and normalisation (oaf-ui#28), with no database."""

import re

import pytest
from argon2 import PasswordHasher

from oaf_api.m01_identity import invitation_code

SHAPE = re.compile(r"[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}")


def test_a_new_code_is_eight_crockford_characters_shown_with_a_dash() -> None:
    codes = {invitation_code.new_code() for _ in range(200)}
    assert all(SHAPE.fullmatch(c) for c in codes), codes
    assert len(codes) > 190  # drawn from secrets, not a constant


@pytest.mark.parametrize(
    "typed",
    ["ABCD-2345", "abcd2345", " abcd - 2345 ", "aBcD2345\n"],
)
def test_input_is_case_insensitive_with_or_without_the_dash(typed: str) -> None:
    assert invitation_code.normalise(typed) == "ABCD2345"


def test_letters_crockford_reads_as_digits_are_read_as_digits() -> None:
    assert invitation_code.normalise("O1IL-ol00") == "0111-0100".replace("-", "")


@pytest.mark.parametrize(
    "typed", ["", "ABCD234", "ABCD23456", "ABCD-234U", "ABCD-23*5", "A" * 65 + "BCD2345"]
)
def test_anything_else_is_not_a_code(typed: str) -> None:
    assert invitation_code.normalise(typed) is None


async def test_the_stored_form_is_argon2id_of_the_canonical_characters() -> None:
    stored = await invitation_code.hash_code("abcd-2345")
    assert stored.startswith("$argon2id$")
    assert "ABCD" not in stored and "abcd" not in stored
    assert PasswordHasher().verify(stored, "ABCD2345")
