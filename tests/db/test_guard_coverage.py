# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The guard job covers every module by discovery, and a module it does not cover is red.

The first block needs no database. The planted module is a migration chain (and a manifest pin) for
a module nobody added to ``MIGRATION_ORDER``: the case oaf-api#143 is about.
"""

import dataclasses
from pathlib import Path

import psycopg
import pytest
from sqlalchemy.engine import Connection

from oaf_api.db.guard import coverage
from oaf_api.db.guard.manifest import MANIFEST, TENANT_WALL, TablePin
from oaf_api.db.migrations import MIGRATION_ORDER, MIGRATION_PACKAGES

REPO = Path(__file__).resolve().parents[2]

# Modules named in ``MIGRATION_ORDER`` that legitimately ship no migration package yet, each with
# the issue that removes it. **Empty as of 4 Nov 2026:** oaf-api#17 left it when it shipped
# ``m04_providers/0001_providers`` and oaf-api#18 when it shipped ``m17_setup/0001_setup``, so
# every module of ``MIGRATION_ORDER`` that this release ships is exercised below and a module that
# lost its migrations fails rather than being excused.
#
# This exists because the test below used to ``pytest.skip`` such a module, which erased the
# distinction the test is for: a module that legitimately ships nothing and a module that **lost**
# its migrations are the same observation, and skipping reported both as fine. Every module of
# MIGRATION_ORDER ships migrations today, and if any of them lost its package tomorrow this test
# would have skipped rather than failed — a check whose failure mode is silence, inside the
# machinery built to stop exactly that (oaf-api#175).
MODULES_WITHOUT_MIGRATIONS_YET: dict[str, str] = {}


def _plant(root: Path, module: str = "m99_planted") -> str:
    versions = root / "oaf_api" / module / "migrations" / "versions"
    versions.mkdir(parents=True)
    (versions / "0001_planted.py").write_text('revision = "0001_planted"\ndown_revision = None\n')
    return f"oaf_api.{module}.migrations"


def test_the_real_tree_is_fully_covered() -> None:
    assert coverage.static_findings() == []
    found = set(coverage.discover_chains())
    shipped = {MIGRATION_PACKAGES[m] for m in coverage.shipped_modules()}
    assert found == shipped
    assert len(found) >= 9  # control: discovery sees the chains at all (oaf + eight modules)


def test_a_planted_migration_chain_outside_the_list_is_a_finding(tmp_path: Path) -> None:
    package = _plant(tmp_path)
    root = tmp_path / "oaf_api"
    assert package in coverage.discover_chains(root)
    findings = coverage.static_findings(root=root)
    assert any(package in f and "not in MIGRATION_PACKAGES" in f for f in findings), findings


def test_odd_layouts_and_empty_chains_are_still_found(tmp_path: Path) -> None:
    odd = tmp_path / "oaf_api" / "m14_x" / "db" / "alembic" / "versions"
    odd.mkdir(parents=True)  # no revision yet, and not under a package named migrations
    findings = coverage.static_findings(root=tmp_path / "oaf_api")
    assert any("oaf_api.m14_x.db.alembic" in f for f in findings), findings


def test_a_misnamed_package_entry_leaves_the_real_chain_unnamed(tmp_path: Path) -> None:
    package = _plant(tmp_path)
    typo = {**MIGRATION_PACKAGES, "m99_planted": package + "x"}
    findings = coverage.static_findings(
        root=tmp_path / "oaf_api", order=(*MIGRATION_ORDER, "m99_planted"), packages=typo
    )
    assert any(package in f and "not in MIGRATION_PACKAGES" in f for f in findings), findings


def test_the_same_planted_chain_is_clean_once_the_list_names_it(tmp_path: Path) -> None:
    package = _plant(tmp_path)
    root = tmp_path / "oaf_api"
    # Control: the planted finding is about the missing list entry and nothing else.
    findings = coverage.static_findings(
        root=root,
        order=(*MIGRATION_ORDER, "m99_planted"),
        packages={**MIGRATION_PACKAGES, "m99_planted": package},
    )
    assert [f for f in findings if "m99_planted" in f] == []


def test_a_pin_for_a_module_outside_the_list_is_a_finding() -> None:
    planted = dataclasses.replace(
        MANIFEST,
        tables={
            **MANIFEST.tables,
            "m99_planted.items": TablePin(policy=TENANT_WALL, migration="m99_planted/0001_x"),
        },
    )
    findings = coverage.static_findings(planted)
    assert any("module m99_planted: pinned by table m99_planted.items" in f for f in findings)
    # A table pinned with no migration (the fixture style) is caught by its schema.
    bare = dataclasses.replace(
        MANIFEST,
        tables={**MANIFEST.tables, "m98_x.t": TablePin(policy=TENANT_WALL, migration=None)},
    )
    assert any("module m98_x" in f for f in coverage.static_findings(bare))


def test_the_order_and_the_package_map_must_agree() -> None:
    findings = coverage.static_findings(order=MIGRATION_ORDER[:-1])
    assert any("differ" in f for f in findings)


def test_migrate_refuses_to_start_with_an_uncovered_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    package = _plant(tmp_path)
    real = coverage.discover_chains()
    monkeypatch.setattr(
        coverage, "discover_chains", lambda root=None: {**real, package: tmp_path / "x"}
    )
    # The URL is unreachable on purpose: the refusal must come before any database is touched.
    assert coverage.migrate_all("postgresql://nobody@127.0.0.1:1/none") == 1
    assert package in capsys.readouterr().err


def test_the_workflow_names_no_module_and_runs_the_discovering_command() -> None:
    text = (REPO / ".github/workflows/test.yml").read_text()
    start = text.index("\n  guard:\n")
    end = text.find("\n  ", start + 11)
    while end != -1 and text[end + 3] == " ":
        end = text.find("\n  ", end + 1)
    runs = text[start : end if end != -1 else len(text)]
    assert "oaf_api.db.guard.coverage migrate" in runs
    assert "--module" not in runs
    assert "--migrations" not in runs


def test_the_database_check_is_clean_when_every_module_is_at_head(owner_conn: Connection) -> None:
    assert coverage.database_findings(owner_conn) == []


def test_every_known_empty_module_is_named_by_both_migration_collections() -> None:
    """An exemption may not name something ``MIGRATION_ORDER`` or ``MIGRATION_PACKAGES`` dropped.

    The parametrised test below iterates ``MIGRATION_ORDER``, so an entry whose module left that
    tuple would never be visited — not reported, not exercised, just silently meaningless. This
    catches that, and the ``MIGRATION_PACKAGES`` half catches a module removed from one collection
    and not the other, which is how a rename goes wrong.

    **What this does NOT establish, stated because the first version of this docstring claimed it
    did.** It does not prove the module still exists. A stale name left in *both* collections with
    no source directory is **indistinguishable from a module not yet built** — measured 3 Nov 2026:
    ``m04_providers`` and ``m17_setup`` are both exempt here and neither has a directory under
    ``src/oaf_api/``, exactly as a deleted module would not. So asserting module existence, which
    is what a review round suggested, would fail the two legitimate entries rather than catch a
    stale one; the finding was right about the hole and its remedy was not.

    The only thing that separates the two cases is the issue named beside each entry, which is why
    every entry carries one and why removing a module means removing its entry in the same change.
    Closing it properly needs something that can read whether that issue is still open, which a
    test cannot. Recorded as a follow-up on oaf-api#175 rather than guessed at here.
    """
    for collection, name in (
        (MIGRATION_ORDER, "MIGRATION_ORDER"),
        (MIGRATION_PACKAGES, "MIGRATION_PACKAGES"),
    ):
        unknown = set(MODULES_WITHOUT_MIGRATIONS_YET) - set(collection)
        assert not unknown, (
            f"MODULES_WITHOUT_MIGRATIONS_YET names {sorted(unknown)}, which {name} does not: "
            f"either the module was renamed and the entry needs the new name, or it is gone and "
            f"the entry should go with it"
        )


@pytest.mark.parametrize("module", [m for m in MIGRATION_ORDER if m != "oaf"])
def test_a_shipped_module_that_was_never_migrated_is_a_finding(
    superuser: psycopg.Connection, owner_conn: Connection, module: str
) -> None:
    # On order-safety, raised by a review round and **not** a defect: every case gets its own
    # freshly-migrated database from the function-scoped ``fresh_db``, so the ``DROP SCHEMA`` below
    # cannot leak into the next parametrised case. The reviewer could not see that — it is in
    # ``tests/dbsupport.py`` and the round was bounded to this diff — and the eight cases passing
    # in one run is the evidence. Noted here so it is not re-raised from this file alone.
    shipped = coverage.shipped_modules()
    if module not in shipped:
        # Not a skip. With the list above empty, a module shipping nothing is a defect for every
        # module in the order, and only an assertion says so.
        assert module in MODULES_WITHOUT_MIGRATIONS_YET, (
            f"{module} ships no migration package and the list of known-empty modules is empty: "
            f"either it lost "
            f"its migrations, or it is new and belongs in MODULES_WITHOUT_MIGRATIONS_YET with the "
            f"issue that will remove it"
        )
        return
    # The other direction, which is the half that stops the list rotting into a permanent
    # exemption: the day a listed module ships migrations, this fails and asks for its entry to be
    # **removed**, because the module should be exercised from then on rather than excused.
    assert module not in MODULES_WITHOUT_MIGRATIONS_YET, (
        f"{module} now ships migrations ({MODULES_WITHOUT_MIGRATIONS_YET[module]} has landed) — "
        f"remove it from MODULES_WITHOUT_MIGRATIONS_YET so this module is exercised"
    )
    assert coverage.database_findings(owner_conn) == []  # control
    owner_conn.rollback()  # the control's read holds locks the DROP would wait on
    superuser.execute(f"DROP SCHEMA {module} CASCADE")
    findings = coverage.database_findings(owner_conn)
    assert any(f.startswith(f"module {module}: at []") for f in findings), findings
