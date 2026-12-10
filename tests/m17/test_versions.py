# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""How a piece's report is compared with its pin (contract M17, 2026-12-10)."""

import pytest

from oaf_api.m17_setup.versions import status_of


@pytest.mark.parametrize(
    ("pinned", "version", "commit", "status"),
    [
        ("0.8.7+8a39a00", "0.8.7", "8a39a00d" + "0" * 32, "matches"),
        ("0.8.7+8A39A00", "0.8.7", "8a39a00d" + "0" * 32, "matches"),
        ("0.8.7+8a39a00", "0.8.7", "7649a36d" + "0" * 32, "differs"),
        ("0.8.7+8a39a00", "0.8.7", None, "differs"),
        ("0.8.7", "0.8.7", None, "matches"),
        ("0.8.7", "0.8.5", "abc", "differs"),
        ("0.8.7+8a39a00", None, None, "not_reported"),
        ("0.8.7+8a", "0.8.7", "8a39a00d" + "0" * 32, "differs"),
    ],
)
def test_a_report_matches_only_the_pin_it_was_built_from(
    pinned: str, version: str | None, commit: str | None, status: str
) -> None:
    assert status_of(pinned, version, commit) == status
