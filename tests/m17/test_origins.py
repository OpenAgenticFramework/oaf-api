# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The origin grammar and the two layout warnings (``m17_setup/origins.py``, oaf-api#18).

Two things are checked here that no other test can see:

* the grammar in ``origins.py`` and the one written into A35's body are the **same text**. One is
  the early refusal that gives a typed mistake a 400 and the other is the wall; a reader has no
  way to tell they have drifted, and a database test cannot see the Python half.
* the ``cross_site`` rule, which ADR 0009 leaves the public-suffix source open on, so the rule is
  stated as cases rather than inferred from a sentence.
"""

import importlib.util
import pathlib

import pytest

from oaf_api.m17_setup import origins

MIGRATION = (
    pathlib.Path(__file__).resolve().parents[2]
    / "src/oaf_api/m17_setup/migrations/versions/0001_setup.py"
)

# Every shape contract M17 section 7 names, and the ones a reviewer asked about besides. The same
# table is run through A35 in ``tests/db/test_m17_definers.py``; neither half may admit what the
# other refuses.
ADMITTED = (
    "https://ui.example.com",
    "http://ui.example.com",
    "http://localhost:5173",
    "http://localhost",
    "https://api.example.com:8443",
    "https://a.b.c.d.example.com",
    "http://127.0.0.1:8000",
    "https://x-y.example-site.com",
)
REFUSED = (
    "https://ui.example.com/setup",  # a path
    "https://ui.example.com/",  # a trailing slash
    "ui.example.com",  # no scheme
    "*",  # the wildcard ADR 0009 point 3 forbids
    "",
    "HTTPS://UI.EXAMPLE.COM",  # an Origin header is lowercased
    "https://UI.example.com",
    "ftp://ui.example.com",
    "https://user:pw@ui.example.com",  # userinfo
    "https://ui.example.com:0",  # not a port
    "https://ui.example.com:99999",  # past 65535
    "https://ui.example.com.",  # a trailing dot
    "https://-ui.example.com",  # a label may not start with a hyphen
    "https://ui..example.com",
    "https://[::1]:8000",  # well formed, and not admitted: named as a limit in the module
    "https://ui.example.com?x=1",
    "https://ui.example.com#x",
    " https://ui.example.com",
    "https://ui.example.com ",
    "https://ui.example.com\nhttps://evil.example",
)


@pytest.mark.parametrize("value", ADMITTED)
def test_an_origin_this_install_records(value: str) -> None:
    assert origins.is_origin(value)


@pytest.mark.parametrize("value", REFUSED)
def test_an_address_that_is_not_an_origin(value: str) -> None:
    assert not origins.is_origin(value)


def test_an_origin_longer_than_the_cap_is_refused() -> None:
    long_host = "https://" + ".".join(["abcdefgh"] * 40) + ".example.com"
    assert len(long_host) > origins.MAX_ORIGIN_LENGTH
    assert not origins.is_origin(long_host)
    # And one just inside it is admitted, so the cap is what refuses the one above rather than
    # the pattern failing on a long host for some other reason.
    inside = "https://" + "a" * (origins.MAX_ORIGIN_LENGTH - len("https://") - len(".example.com"))
    assert origins.is_origin(inside + ".example.com")


def _migration() -> object:
    """The migration module itself, so the statements it runs are what is compared."""
    spec = importlib.util.spec_from_file_location("m17_0001", MIGRATION)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_grammar_is_the_same_as_the_one_the_definers_use() -> None:
    """The anti-drift check between the two halves, against the statements the migration runs
    rather than against its prose. The **live** function body is compared to this same constant
    from the database in ``tests/db/test_m17_definers.py``, which is the third copy of the claim
    and the only one that can see what is actually installed."""
    migration = _migration()
    assert migration.ORIGIN == origins.ORIGIN_PATTERN  # type: ignore[attr-defined]
    anchored = f"'^{origins.ORIGIN_PATTERN}$'"
    bodies = [d for d in migration.DEFINERS if "write_install_settings" in d]  # type: ignore[attr-defined]
    assert len(bodies) == 1 and anchored in bodies[0]
    # The column check on the array is built from the same text, so it is read off the DDL.
    ddl = " ".join(migration.TABLES)  # type: ignore[attr-defined]
    assert f"'^({origins.ORIGIN_PATTERN}( {origins.ORIGIN_PATTERN})*)?$'" in ddl
    assert anchored in ddl  # install_settings.api_public_origin


def test_the_bounds_are_the_same_in_both_halves() -> None:
    migration = _migration()
    assert migration.MAX_ORIGIN_LENGTH == origins.MAX_ORIGIN_LENGTH  # type: ignore[attr-defined]
    assert migration.MAX_UI_ORIGINS == origins.MAX_UI_ORIGINS  # type: ignore[attr-defined]
    body = [d for d in migration.DEFINERS if "write_install_settings" in d][0]  # type: ignore[attr-defined]
    assert f"cardinality(p_ui_origins) > {origins.MAX_UI_ORIGINS}" in body
    assert f"length(o) > {origins.MAX_ORIGIN_LENGTH}" in body


# The four cases of the contract suite's ``test_cross_site_or_plain_http_layout_warns``, and the
# ones that decide what "the same site" means here.
@pytest.mark.parametrize(
    ("api", "uis", "expected"),
    [
        ("https://api.example.com", ["https://ui.example.com"], set()),
        ("https://api.example.com", ["https://app.example.org"], {"cross_site"}),
        ("http://api.example.com", ["http://ui.example.com"], {"not_https"}),
        (
            "http://api.example.com",
            ["https://ui.example.org"],
            {"cross_site", "not_https"},
        ),
        # The API's own scheme decides ``not_https`` as much as the UI's: the refresh cookie's
        # Secure is read off the API origin (ADR 0009 point 5).
        ("http://api.example.com", ["https://ui.example.com"], {"not_https"}),
        # The local layout of ADR 0009 point 11 is same-site, and plain HTTP, and says so.
        ("http://localhost:8000", ["http://localhost:5173"], {"not_https"}),
        # One cross-site origin among same-site ones is enough.
        (
            "https://api.example.com",
            ["https://ui.example.com", "https://app.example.org"],
            {"cross_site"},
        ),
        # No UI origin recorded: nothing to be cross-site with.
        ("https://api.example.com", [], set()),
    ],
)
def test_the_warnings_of_a_recorded_layout(api: str, uis: list[str], expected: set[str]) -> None:
    assert set(origins.warnings_for(api, uis)) == expected


def test_the_operator_can_add_the_cross_site_warning_and_never_remove_one() -> None:
    """ADR 0009 point 3 records the classification rather than deriving it, because the
    public-suffix source is unsettled. The derived rule reads ``foo.co.uk`` and ``bar.co.uk`` as
    one site, which is the reassuring direction, so the recorded flag can only add the warning.
    """
    same_site = ("https://api.example.com", ["https://ui.example.com"])
    assert origins.warnings_for(*same_site) == []
    assert origins.warnings_for(*same_site, cross_site_recorded=True) == ["cross_site"]
    cross = ("https://api.example.com", ["https://ui.example.org"])
    assert origins.warnings_for(*cross, cross_site_recorded=False) == ["cross_site"]
    # The limit, stated as a case so nobody has to find it in a docstring: these are two sites and
    # the derived rule says one. This is why the flag exists.
    assert origins.warnings_for("https://api.foo.co.uk", ["https://ui.bar.co.uk"]) == []


def test_the_site_of_an_origin() -> None:
    assert origins.site("https://api.example.com:8443") == "example.com"
    assert origins.site("http://localhost:5173") == "localhost"
    assert origins.site("https://example.com") == "example.com"
