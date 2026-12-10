# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Release generations and ``oaf-release-record`` (contract M05 *Amendments (2026-12-09,
OpenAgenticFramework#33)*, section 7's four names and the step's other rules).

The id and its canonical form run with no database. The step runs on a migrated database on the
migrate login, after ``oaf-platform-install`` has installed a signed ``oaf/assistant`` from the
same mounts.
"""

import json
import re
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import psycopg
import pytest
from oaf_kernel.contracts.m05_tools import PlatformPackage

from oaf_api.m05_tools import release_generations
from oaf_api.m05_tools.platform_install import UNSET_ROOT
from oaf_api.m05_tools.release_generations import (
    RecordedGeneration,
    ReleaseRecordError,
    _read_engines,
    canonical_json,
    generation_id,
    read_platform_packages,
    record_release_generation,
)
from tests.dbsupport import Install, admin, clear_release_generations
from tests.m05.platform_packages import (
    PLATFORM_ROOT,
    PlatformInstaller,
    assistant_manifest,
    signed_mount,
)

ENGINES: dict[str, Any] = {
    "engines": [{"engine_id": "minimal", "version": "0.4.0", "image_digest": "sha256:" + "01" * 32}]
}
OTHER_ENGINES: dict[str, Any] = {
    "engines": [{"engine_id": "minimal", "version": "0.5.0", "image_digest": "sha256:" + "02" * 32}]
}
ASSISTANT = PlatformPackage(
    publisher="oaf", name="assistant", version="1.0.0", identity_digest="sha256:" + "0a" * 32
)
BUILTIN = PlatformPackage(
    publisher="oaf", name="builtin", version="1.0.0", identity_digest="sha256:" + "0b" * 32
)

ROOT = Path(__file__).resolve().parents[2]


# --- the id, no database --------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _no_generation_yet(request: pytest.FixtureRequest) -> None:
    """These tests record and read generations themselves, so each database starts with none,
    not with the test databases' ``TEST_GENERATION``."""
    if "fresh_db" in request.fixturenames:
        clear_release_generations(request.getfixturevalue("fresh_db"))


def test_canonical_json_sorts_keys_by_utf16_and_writes_no_whitespace() -> None:
    assert canonical_json({"b": [1, True, None], "a": "x"}) == b'{"a":"x","b":[1,true,null]}'
    # U+FFFD sorts after U+1F600 in code points but before it in UTF-16 code units.
    assert canonical_json({"�": 1, "\U0001f600": 2}) == '{"\U0001f600":2,"�":1}'.encode()
    assert canonical_json({"s": "é\n"}) == '{"s":"é\\n"}'.encode()


def test_canonical_json_refuses_what_it_cannot_reproduce() -> None:
    for value in ({"n": 1.5}, {1: "a"}, {"s": {1, 2}}):
        with pytest.raises(ReleaseRecordError):
            canonical_json(value)


def test_the_id_is_the_digest_of_the_canonical_body() -> None:
    import hashlib

    body = {
        "engines": ENGINES,
        "platform_packages": [
            {
                "publisher": "oaf",
                "name": "assistant",
                "version": "1.0.0",
                "identity_digest": ASSISTANT.identity_digest,
            }
        ],
    }
    expected = "sha256:" + hashlib.sha256(canonical_json(body)).hexdigest()
    assert generation_id(ENGINES, [ASSISTANT]) == expected
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", expected)


def test_the_id_ignores_package_order_and_changes_with_any_half() -> None:
    same = generation_id(ENGINES, [ASSISTANT, BUILTIN])
    assert generation_id(ENGINES, [BUILTIN, ASSISTANT]) == same
    assert generation_id(OTHER_ENGINES, [ASSISTANT, BUILTIN]) != same
    newer = ASSISTANT.model_copy(update={"version": "1.0.1"})
    assert generation_id(ENGINES, [newer, BUILTIN]) != same
    redigested = ASSISTANT.model_copy(update={"identity_digest": "sha256:" + "0c" * 32})
    assert generation_id(ENGINES, [redigested, BUILTIN]) != same
    assert generation_id(ENGINES, []) != same


def test_a_descriptor_file_that_does_not_parse_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ReleaseRecordError):
        _read_engines(None)
    with pytest.raises(ReleaseRecordError):
        _read_engines(tmp_path / "missing.json")
    bad = tmp_path / "engines.json"
    bad.write_text("{not json")
    with pytest.raises(ReleaseRecordError):
        _read_engines(bad)
    bad.write_text(json.dumps({"engines": [{"engine_id": "minimal"}]}))
    with pytest.raises(ReleaseRecordError):
        _read_engines(bad)
    good = tmp_path / "good.json"
    good.write_text(json.dumps(ENGINES))
    assert _read_engines(good) == ENGINES


def test_a_refused_release_exits_non_zero_and_prints_no_generation(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """``migrate-api`` fails, so no service starts."""

    async def refuse(settings: Any) -> RecordedGeneration:
        raise ReleaseRecordError("platform package oaf/assistant 1.0.0 is not stored")

    async def record(settings: Any) -> RecordedGeneration:
        return RecordedGeneration(generation="sha256:" + "ab" * 32, recorded=False)

    monkeypatch.setattr("oaf_api.settings.Settings", lambda: object())
    monkeypatch.setattr(release_generations, "run_once", refuse)
    assert release_generations.main([]) == 1
    captured = capsys.readouterr()
    assert "release generation:" not in captured.out
    assert "not stored" in captured.err
    monkeypatch.setattr(release_generations, "run_once", record)
    assert release_generations.main([]) == 0
    assert capsys.readouterr().out == f"release generation: sha256:{'ab' * 32} (already recorded)\n"


# --- no migration reads the table -----------------------------------------------------------------

_READS = re.compile(
    r"\b(?:FROM|JOIN)\s+(?:m05_tools\.)?installation_release_generations\b", re.IGNORECASE
)


def _migration_texts() -> list[tuple[Path, str]]:
    files = sorted(ROOT.glob("src/oaf_api/*/migrations/versions/*.py"))
    assert len(files) > 100, "the migration glob found too few files to mean anything"
    return [(f, f.read_text("utf-8")) for f in files]


def test_no_migration_reads_release_generations() -> None:
    """Point 3: no migration selects, joins or subqueries the table; creating it and indexing it
    are allowed. The planted text is the positive control, and the table's own migration is in
    the list scanned."""
    texts = _migration_texts()
    assert any("CREATE TABLE" in t and "installation_release_generations" in t for _, t in texts)
    for planted in (
        "SELECT generation FROM m05_tools.installation_release_generations",
        "select 1 from installation_release_generations where is_current",
        "UPDATE x SET y = g.generation FROM m05_tools.installation_release_generations g",
        "SELECT * FROM a JOIN m05_tools.installation_release_generations g ON true",
    ):
        assert _READS.search(planted), planted
    readers = [str(path.relative_to(ROOT)) for path, t in texts if _READS.search(t)]
    assert readers == []


# --- the step, on a migrated database -------------------------------------------------------------


@pytest.fixture
async def installer(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[PlatformInstaller]:
    made = PlatformInstaller(install.url("oaf_owner", fresh_db), tmp_path)
    try:
        yield made
    finally:
        await made.close()


def _rows(fresh_db: str) -> list[tuple[Any, ...]]:
    with admin(fresh_db) as su:
        return su.execute(
            "SELECT generation, engine_descriptors, platform_packages, is_current "
            "FROM m05_tools.installation_release_generations ORDER BY recorded_at"
        ).fetchall()


async def _record(installer: PlatformInstaller, engines: Any = ENGINES) -> RecordedGeneration:
    packages = await read_platform_packages(
        installer.engine, installer.mounts, PLATFORM_ROOT.fingerprint, platform_version="99.0.0"
    )
    return await record_release_generation(installer.engine, engines, packages)


@pytest.mark.asyncio
async def test_release_record_writes_the_generation_after_platform_install(
    installer: PlatformInstaller, fresh_db: str
) -> None:
    digest = signed_mount(installer.mounts, assistant_manifest("1.0.0"))
    assert _rows(fresh_db) == []
    await installer.run()
    done = await _record(installer)
    assert done.recorded
    expected_package = {
        "publisher": "oaf",
        "name": "assistant",
        "version": "1.0.0",
        "identity_digest": digest,
    }
    assert done.generation == generation_id(ENGINES, [PlatformPackage(**expected_package)])
    assert _rows(fresh_db) == [(done.generation, ENGINES, [expected_package], True)]


@pytest.mark.asyncio
async def test_a_release_with_the_same_engines_and_packages_writes_no_new_generation(
    installer: PlatformInstaller, fresh_db: str
) -> None:
    signed_mount(installer.mounts, assistant_manifest("1.0.0"))
    await installer.run()
    first = await _record(installer)
    again = await _record(installer)
    assert (again.generation, again.recorded) == (first.generation, False)
    assert [(r[0], r[3]) for r in _rows(fresh_db)] == [(first.generation, True)]
    # A release with other engines is another generation and becomes the current one; the old
    # row stays, unchanged, and is no longer current.
    upgraded = await _record(installer, OTHER_ENGINES)
    assert upgraded.recorded and upgraded.generation != first.generation
    rows = _rows(fresh_db)
    assert [(r[0], r[3]) for r in rows] == [(first.generation, False), (upgraded.generation, True)]
    assert rows[0][1] == ENGINES
    # Rolling back to the first release's content moves current back without a new row.
    back = await _record(installer)
    assert (back.generation, back.recorded) == (first.generation, False)
    assert [(r[0], r[3]) for r in _rows(fresh_db)] == [
        (first.generation, True),
        (upgraded.generation, False),
    ]


@pytest.mark.asyncio
async def test_release_record_fails_when_a_named_package_is_not_stored(
    installer: PlatformInstaller, fresh_db: str
) -> None:
    """The mount is in the image but ``oaf-platform-install`` did not store it: the step is
    refused and records nothing, so no generation names a package the install does not hold."""
    signed_mount(installer.mounts, assistant_manifest("1.0.0"))
    with pytest.raises(ReleaseRecordError, match="not stored"):
        await _record(installer)
    assert _rows(fresh_db) == []
    # A stored copy of the same version with another digest is refused the same way.
    stored = await installer.run()
    assert stored[0].identity_digest != ASSISTANT.identity_digest
    with pytest.raises(ReleaseRecordError, match="not stored"):
        await record_release_generation(installer.engine, ENGINES, [ASSISTANT])
    assert _rows(fresh_db) == []


@pytest.mark.asyncio
async def test_a_release_with_no_platform_root_records_engines_only(
    installer: PlatformInstaller, fresh_db: str
) -> None:
    signed_mount(installer.mounts, assistant_manifest("1.0.0"))
    for root in (None, UNSET_ROOT):
        assert (
            await read_platform_packages(
                installer.engine, installer.mounts, root, platform_version="99.0.0"
            )
            == []
        )
    done = await record_release_generation(installer.engine, ENGINES, [])
    assert _rows(fresh_db) == [(done.generation, ENGINES, [], True)]


@pytest.mark.asyncio
async def test_the_api_login_reads_the_table_and_cannot_write_it(
    installer: PlatformInstaller, install: Install, fresh_db: str
) -> None:
    done = await record_release_generation(installer.engine, ENGINES, [])
    with psycopg.connect(install.url("oaf_app", fresh_db).replace("+psycopg", "")) as conn:
        assert conn.execute(
            "SELECT generation FROM m05_tools.installation_release_generations"
        ).fetchall() == [(done.generation,)]
        conn.rollback()
        for statement in (
            "UPDATE m05_tools.installation_release_generations SET is_current = false",
            "DELETE FROM m05_tools.installation_release_generations",
            "INSERT INTO m05_tools.installation_release_generations VALUES "
            f"('sha256:{'cd' * 32}', '{{}}', '[]', now(), false)",
        ):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(statement)
            conn.rollback()


@pytest.mark.asyncio
async def test_the_table_holds_one_current_row_and_a_well_formed_id(
    installer: PlatformInstaller, fresh_db: str
) -> None:
    first = await record_release_generation(installer.engine, ENGINES, [])
    with admin(fresh_db) as su:
        with pytest.raises(psycopg.errors.UniqueViolation):
            su.execute(
                "INSERT INTO m05_tools.installation_release_generations VALUES "
                f"('sha256:{'cd' * 32}', '{{}}', '[]', now(), true)"
            )
        su.rollback()
        with pytest.raises(psycopg.errors.CheckViolation):
            su.execute(
                "INSERT INTO m05_tools.installation_release_generations VALUES "
                "('sha256:short', '{}', '[]', now(), false)"
            )
    assert [r[0] for r in _rows(fresh_db)] == [first.generation]


@pytest.mark.asyncio
async def test_the_same_copy_in_two_mounts_is_listed_once(
    installer: PlatformInstaller, fresh_db: str
) -> None:
    """Install stores it once, so the generation lists it once: the same release laid out with
    one mount or two is one generation."""
    import shutil

    digest = signed_mount(installer.mounts, assistant_manifest("1.0.0"))
    one = await read_platform_packages(
        installer.engine, installer.mounts, PLATFORM_ROOT.fingerprint, platform_version="99.0.0"
    )
    shutil.copytree(installer.mounts / digest.removeprefix("sha256:"), installer.mounts / "copy")
    two = await read_platform_packages(
        installer.engine, installer.mounts, PLATFORM_ROOT.fingerprint, platform_version="99.0.0"
    )
    assert [p.identity_digest for p in two] == [digest]
    assert generation_id(ENGINES, two) == generation_id(ENGINES, one)


@pytest.mark.asyncio
async def test_a_mount_install_would_refuse_is_refused_here_too(
    installer: PlatformInstaller, fresh_db: str
) -> None:
    """A platform version newer than this release is refused by install, and by the record."""
    from oaf_kernel.errors import ApiError

    signed_mount(installer.mounts, assistant_manifest("1.0.0"))
    with pytest.raises(ApiError):
        await read_platform_packages(
            installer.engine, installer.mounts, PLATFORM_ROOT.fingerprint, platform_version="0.0.1"
        )
