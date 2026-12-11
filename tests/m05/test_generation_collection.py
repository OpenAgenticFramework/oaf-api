# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Collecting release generations (contract M05 *Amendments (2026-12-10, OpenAgenticFramework#35)*
section 7's seven names, and M17's two for ``oaf-admin collect-generations``).

Runs on a migrated database. The collection logs in as ``oaf_maint``, as the operator's command
does; generations are recorded by the release step on the migrate login; the rows that name a
generation are written by the superuser with foreign keys off, because what is under test is
which generations are named, not how a version is published (M06 and M08 test that).
"""

import asyncio
import io
import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpx
import psycopg
import pytest
from oaf_kernel.errors import ApiError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.db.login import login_engine
from oaf_api.m05_tools.generation_collection import (
    CollectionRefused,
    GenerationCollector,
    check_generation_storable,
)
from oaf_api.m05_tools.release_generations import (
    RecordedGeneration,
    ReleaseRecordError,
    record_release_generation,
)
from oaf_api.m17_setup.commands import collect_generations as cg
from oaf_api.m17_setup.commands import oaf_admin
from oaf_api.m17_setup.commands.collect_generations import collect_generations
from tests.dbsupport import Install, admin, clear_release_generations, url_for
from tests.m06.harness import maint_password

IMAGE_X = "sha256:" + "a1" * 32
IMAGE_Y = "sha256:" + "a2" * 32
IMAGE_Z = "sha256:" + "a3" * 32


def _engines(version: str, *images: str) -> dict[str, Any]:
    return {
        "engines": [
            {"engine_id": f"e{n}", "version": version, "image_digest": image}
            for n, image in enumerate(images)
        ]
    }


class Runs:
    """M09's answer: a fixed set, or a refusal."""

    def __init__(self, names: set[str] | None = None, *, fails: bool = False) -> None:
        self.names = names or set()
        self.fails = fails

    async def generations_in_use(self) -> set[str]:
        if self.fails:
            raise RuntimeError("orchestrator unreachable")
        return set(self.names)


@pytest.fixture(autouse=True)
def no_generations(fresh_db: str) -> None:
    """The template database records a current test generation; these tests are about which
    generations a collection keeps, so each starts from none, as before the first release."""
    clear_release_generations(fresh_db)


@pytest.fixture
async def owner(install: Install, fresh_db: str) -> AsyncIterator[AsyncEngine]:
    engine = login_engine(install.url("oaf_owner", fresh_db))
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
async def maint(install: Install, fresh_db: str) -> AsyncIterator[AsyncEngine]:
    engine = login_engine(url_for("oaf_maint", maint_password(install), fresh_db))
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
def su(fresh_db: str) -> Iterator[psycopg.Connection]:
    with admin(fresh_db) as conn:
        yield conn


async def _three(owner: AsyncEngine) -> tuple[str, str, str]:
    """G1 names X, G2 names X and Y, G3 (current) names Y and Z."""
    g1 = await record_release_generation(owner, _engines("1.0.0", IMAGE_X), [])
    g2 = await record_release_generation(owner, _engines("2.0.0", IMAGE_X, IMAGE_Y), [])
    g3 = await record_release_generation(owner, _engines("3.0.0", IMAGE_Y, IMAGE_Z), [])
    return g1.generation, g2.generation, g3.generation


def _stored(su: psycopg.Connection) -> dict[str, tuple[bool, bool]]:
    return {
        r[0]: (r[1], r[2])
        for r in su.execute(
            "SELECT generation, is_current, collecting "
            "FROM m05_tools.installation_release_generations"
        ).fetchall()
    }


_ROW = {
    "agent_version": (
        "INSERT INTO m06_agents.agent_versions (tenant_id, agent_id, version, definition, "
        "created_by, release_generation) VALUES (%s, %s, 1, '{}', 'usr_1', %s)"
    ),
    "agent_snapshot": (
        "INSERT INTO m06_agents.agent_test_snapshots (tenant_id, agent_id, draft_revision, "
        "definition, created_by, release_generation) VALUES (%s, %s, 1, '{}', 'usr_1', %s)"
    ),
    "workflow_version": (
        "INSERT INTO m08_workflows.workflow_versions (tenant_id, workflow_id, version, frozen, "
        "published_by, release_generation) VALUES (%s, %s, 1, '{}', 'usr_1', %s)"
    ),
    "workflow_snapshot": (
        "INSERT INTO m08_workflows.workflow_test_snapshots (tenant_id, workflow_id, "
        "draft_revision, frozen, created_by, release_generation) "
        "VALUES (%s, %s, 1, '{}', 'usr_1', %s)"
    ),
}


def _name(conn: psycopg.Connection, kind: str, generation: str) -> None:
    """A row of ``kind`` naming ``generation``, foreign keys and triggers off (superuser)."""
    conn.execute("SET LOCAL session_replication_role = replica")
    conn.execute(_ROW[kind], (uuid.uuid4(), uuid.uuid4(), generation))


def _name_committed(su: psycopg.Connection, kind: str, generation: str) -> None:
    with su.transaction():
        _name(su, kind, generation)


async def _storable(engine: AsyncEngine, generation: str) -> bool:
    from oaf_kernel.db import maintenance_transaction

    try:
        async with maintenance_transaction(engine) as conn:
            await conn.execute(text("SELECT pg_advisory_xact_lock_shared(5, 2)"))
            await check_generation_storable(conn, generation)
    except ApiError as exc:
        assert exc.code == "request.validation"
        assert exc.details == {"field": "target_generation"}
        return False
    return True


@pytest.mark.asyncio
async def test_collect_removes_a_generation_nothing_names(
    owner: AsyncEngine, maint: AsyncEngine, su: psycopg.Connection
) -> None:
    g1, g2, g3 = await _three(owner)
    found = await GenerationCollector(maint, Runs()).collect_release_generations(dry_run=False)
    assert found.collected == tuple(sorted((g1, g2)))
    assert [(k.generation, k.reasons) for k in found.kept] == [(g3, ("current",))]
    # X was named only by the two collected; Y is still named by G3.
    assert found.unreferenced_images == (IMAGE_X,)
    assert _stored(su) == {g3: (True, False)}


@pytest.mark.asyncio
async def test_collect_keeps_a_generation_a_published_version_or_a_waiting_run_names(
    owner: AsyncEngine, maint: AsyncEngine, su: psycopg.Connection
) -> None:
    g1, g2, g3 = await _three(owner)
    g4 = (await record_release_generation(owner, _engines("4.0.0", IMAGE_Z), [])).generation
    _name_committed(su, "agent_version", g1)
    _name_committed(su, "workflow_version", g1)
    _name_committed(su, "workflow_version", g2)
    found = await GenerationCollector(maint, Runs({g3})).collect_release_generations(dry_run=False)
    assert found.collected == ()
    assert {k.generation: k.reasons for k in found.kept} == {
        g4: ("current",),
        g1: ("agent_version", "workflow_version"),
        g2: ("workflow_version",),
        g3: ("run",),
    }
    assert found.unreferenced_images == ()
    # Every candidate is stored again, unmarked.
    assert _stored(su) == {
        g1: (False, False),
        g2: (False, False),
        g3: (False, False),
        g4: (True, False),
    }


@pytest.mark.asyncio
async def test_collect_keeps_a_generation_only_a_test_snapshot_names(
    owner: AsyncEngine, maint: AsyncEngine, su: psycopg.Connection
) -> None:
    g1, g2, g3 = await _three(owner)
    _name_committed(su, "agent_snapshot", g1)
    _name_committed(su, "workflow_snapshot", g2)
    found = await GenerationCollector(maint, Runs()).collect_release_generations(dry_run=False)
    assert found.collected == ()
    assert {k.generation: k.reasons for k in found.kept} == {
        g3: ("current",),
        g1: ("test_snapshot",),
        g2: ("test_snapshot",),
    }
    assert set(_stored(su)) == {g1, g2, g3}


class _Pausing:
    """M09 answering only once the test lets it, so the test can look mid-collection."""

    def __init__(self) -> None:
        self.asked = asyncio.Event()
        self.answer = asyncio.Event()

    async def generations_in_use(self) -> set[str]:
        self.asked.set()
        await self.answer.wait()
        return set()


@pytest.mark.asyncio
async def test_a_collecting_generation_is_refused_as_a_migration_target(
    owner: AsyncEngine, maint: AsyncEngine, su: psycopg.Connection
) -> None:
    g1, _g2, g3 = await _three(owner)
    assert await _storable(maint, g1)
    runs = _Pausing()
    task = asyncio.create_task(
        GenerationCollector(maint, runs).collect_release_generations(dry_run=False)
    )
    await asyncio.wait_for(runs.asked.wait(), 10)
    # Marked: refused as a target, and the release step cannot make it current.
    assert _stored(su)[g1] == (False, True)
    assert not await _storable(maint, g1)
    assert await _storable(maint, g3)
    with pytest.raises(ReleaseRecordError, match="being collected"):
        await record_release_generation(owner, _engines("1.0.0", IMAGE_X), [])
    runs.answer.set()
    found = await task
    assert g1 in found.collected
    # Gone now: a name that is not stored is refused as well.
    assert not await _storable(maint, g1)


@pytest.mark.asyncio
async def test_a_collection_waits_for_a_migration_in_flight_and_keeps_its_target(
    install: Install, fresh_db: str, owner: AsyncEngine, maint: AsyncEngine, su: psycopg.Connection
) -> None:
    """A migration holds the shared lock from checking its target until its version is stored:
    the collection's mark waits for it, then sees the version and keeps the target."""
    g1, g2, g3 = await _three(owner)
    with admin(fresh_db) as writer:
        writer.autocommit = False
        writer.execute("SELECT pg_advisory_xact_lock_shared(5, 2)")
        assert writer.execute(
            "SELECT collecting FROM m05_tools.installation_release_generations "
            "WHERE generation = %s",
            (g1,),
        ).fetchone() == (False,)
        task = asyncio.create_task(
            GenerationCollector(maint, Runs()).collect_release_generations(dry_run=False)
        )
        await asyncio.sleep(0.5)
        assert not task.done()
        assert _stored(su)[g1] == (False, False)
        _name(writer, "agent_version", g1)
        writer.commit()
    found = await asyncio.wait_for(task, 10)
    assert found.collected == (g2,)
    assert {k.generation: k.reasons for k in found.kept} == {
        g3: ("current",),
        g1: ("agent_version",),
    }


@pytest.mark.asyncio
async def test_a_publish_that_read_the_old_current_generation_keeps_it_from_collection(
    install: Install, fresh_db: str, owner: AsyncEngine, maint: AsyncEngine, su: psycopg.Connection
) -> None:
    """A publish reads G under the shared lock; a release makes H current (it waits for the
    publish); a collection starts; G is kept."""
    g = (await record_release_generation(owner, _engines("1.0.0", IMAGE_X), [])).generation
    with admin(fresh_db) as publish:
        publish.autocommit = False
        publish.execute("SELECT pg_advisory_xact_lock_shared(5, 2)")
        read = publish.execute(
            "SELECT generation FROM m05_tools.installation_release_generations WHERE is_current"
        ).fetchone()
        assert read == (g,)
        release = asyncio.create_task(
            record_release_generation(owner, _engines("2.0.0", IMAGE_Y), [])
        )
        await asyncio.sleep(0.5)
        assert not release.done()
        _name(publish, "agent_version", g)
        publish.commit()
    h: RecordedGeneration = await asyncio.wait_for(release, 10)
    assert h.generation != g
    found = await GenerationCollector(maint, Runs()).collect_release_generations(dry_run=False)
    assert found.collected == ()
    assert {k.generation: k.reasons for k in found.kept} == {
        h.generation: ("current",),
        g: ("agent_version",),
    }


@pytest.mark.asyncio
async def test_collect_deletes_nothing_when_a_module_cannot_answer(
    owner: AsyncEngine, maint: AsyncEngine, su: psycopg.Connection
) -> None:
    g1, g2, g3 = await _three(owner)
    with pytest.raises(CollectionRefused) as refused:
        await GenerationCollector(maint, Runs(fails=True)).collect_release_generations(
            dry_run=False
        )
    assert refused.value.module == "M09"
    assert _stored(su) == {g1: (False, False), g2: (False, False), g3: (True, False)}
    for generation in (g1, g2):
        assert await _storable(maint, generation)
    # M06 unreadable: the same, naming M06. Dropping the column is the planted fault.
    su.execute("ALTER TABLE m06_agents.agent_test_snapshots RENAME COLUMN release_generation TO x")
    with pytest.raises(CollectionRefused) as refused:
        await GenerationCollector(maint, Runs()).collect_release_generations(dry_run=False)
    assert refused.value.module == "M06"
    assert _stored(su) == {g1: (False, False), g2: (False, False), g3: (True, False)}


@pytest.mark.asyncio
async def test_collect_a_dry_run_marks_and_deletes_nothing(
    owner: AsyncEngine, maint: AsyncEngine, su: psycopg.Connection
) -> None:
    g1, g2, g3 = await _three(owner)
    found = await GenerationCollector(maint, Runs()).collect_release_generations(dry_run=True)
    assert found.collected == tuple(sorted((g1, g2)))
    assert found.unreferenced_images == (IMAGE_X,)
    assert _stored(su) == {g1: (False, False), g2: (False, False), g3: (True, False)}


@pytest.mark.asyncio
async def test_a_mark_a_dead_collection_left_is_taken_again(
    owner: AsyncEngine, maint: AsyncEngine, su: psycopg.Connection
) -> None:
    g1, g2, g3 = await _three(owner)
    su.execute(
        "UPDATE m05_tools.installation_release_generations SET collecting = true "
        "WHERE generation = %s",
        (g1,),
    )
    found = await GenerationCollector(maint, Runs()).collect_release_generations(dry_run=False)
    assert found.collected == tuple(sorted((g1, g2)))
    assert set(_stored(su)) == {g3}


@pytest.mark.asyncio
async def test_the_current_generation_cannot_be_marked(
    owner: AsyncEngine, su: psycopg.Connection
) -> None:
    _g1, _g2, g3 = await _three(owner)
    with pytest.raises(psycopg.errors.CheckViolation):
        su.execute(
            "UPDATE m05_tools.installation_release_generations SET collecting = true "
            "WHERE generation = %s",
            (g3,),
        )


@pytest.mark.asyncio
async def test_a_write_that_read_a_generation_now_being_collected_is_refused(
    owner: AsyncEngine, maint: AsyncEngine, su: psycopg.Connection
) -> None:
    """Every generation-storing write calls ``hold_generation`` after reading the current
    generation outside its transaction: a generation marked or gone since is refused there with
    ``platform.unavailable`` (try again), so nothing can name it behind a collection's back."""
    from oaf_kernel.db import maintenance_transaction

    from oaf_api.m05_tools.release_generations import hold_generation

    g1, _g2, g3 = await _three(owner)
    su.execute(
        "UPDATE m05_tools.installation_release_generations SET collecting = true "
        "WHERE generation = %s",
        (g1,),
    )
    for generation in (g1, "sha256:" + "9" * 64):
        with pytest.raises(ApiError) as refused:
            async with maintenance_transaction(maint) as conn:
                await hold_generation(conn, generation)
        assert refused.value.code == "platform.unavailable"
    async with maintenance_transaction(maint) as conn:
        await hold_generation(conn, g3)
        await hold_generation(conn, None)


# --- M17: oaf-admin collect-generations -----------------------------------------------------------


@pytest.mark.asyncio
async def test_collect_generations_with_yes_collects_an_unused_generation_and_lists_its_images(
    install: Install, fresh_db: str, owner: AsyncEngine, su: psycopg.Connection
) -> None:
    g1, g2, g3 = await _three(owner)
    out = io.StringIO()
    found = await collect_generations(
        url_for("oaf_maint", maint_password(install), fresh_db), yes=True, out=out, runs=Runs()
    )
    assert found.collected == tuple(sorted((g1, g2)))
    assert set(_stored(su)) == {g3}
    text = out.getvalue()
    assert f"collected: {g1}\n" in text and f"collected: {g2}\n" in text
    assert f"kept: {g3} (current)\n" in text
    # X was named only by the two collected; Y is still named by G3, so it is not listed.
    assert f"docker image rm <repository>@{IMAGE_X}\n" in text
    assert f"docker image rm <repository>@{IMAGE_Y}" not in text


@pytest.mark.asyncio
async def test_collect_generations_lists_each_stored_generations_images_to_pre_load(
    install: Install, fresh_db: str, owner: AsyncEngine
) -> None:
    g1, g2, g3 = await _three(owner)
    out = io.StringIO()
    await collect_generations(
        url_for("oaf_maint", maint_password(install), fresh_db), yes=False, out=out, runs=Runs()
    )
    listing = out.getvalue().split("would collect:")[0]
    assert listing.splitlines()[2:] == [
        f"  {g1}",
        f"    {IMAGE_X}",
        f"  {g2}",
        f"    {IMAGE_X}",
        f"    {IMAGE_Y}",
        f"  {g3} (current)",
        f"    {IMAGE_Y}",
        f"    {IMAGE_Z}",
    ]


@pytest.mark.asyncio
async def test_collect_generations_without_yes_collects_nothing(
    install: Install, fresh_db: str, owner: AsyncEngine, su: psycopg.Connection
) -> None:
    g1, g2, g3 = await _three(owner)
    out = io.StringIO()
    found = await collect_generations(
        url_for("oaf_maint", maint_password(install), fresh_db), yes=False, out=out, runs=Runs()
    )
    assert found.collected == tuple(sorted((g1, g2)))
    assert set(_stored(su)) == {g1, g2, g3}
    assert f"would collect: {g1}\n" in out.getvalue()
    assert "run again with --yes" in out.getvalue()


def _seed_three(install: Install, fresh_db: str) -> tuple[str, str, str]:
    async def seed() -> tuple[str, str, str]:
        engine = login_engine(install.url("oaf_owner", fresh_db))
        try:
            return await _three(engine)
        finally:
            await engine.dispose()

    return asyncio.run(seed())


def _count_generations(fresh_db: str) -> int:
    with admin(fresh_db) as su:
        row = su.execute(
            "SELECT count(*) FROM m05_tools.installation_release_generations"
        ).fetchone()
    assert row is not None
    return int(row[0])


def test_collect_generations_refuses_without_a_service_token(
    install: Install,
    fresh_db: str,
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """No token, no way to ask M09: the command says so, collects nothing and exits 1."""
    _seed_three(install, fresh_db)
    monkeypatch.setenv(
        oaf_admin.MAINT_URL_ENV, url_for("oaf_maint", maint_password(install), fresh_db)
    )
    monkeypatch.setenv(cg.TOKEN_FILE_ENV, str(tmp_path / "absent.token"))
    assert oaf_admin.main(["collect-generations", "--yes", "--no-prompt"]) == 1
    captured = capsys.readouterr()
    assert "nothing collected: M09 could not answer" in captured.err
    assert "no service token at" in captured.err
    # The images to pre-load are listed even though the collection could not run.
    assert f"    {IMAGE_Z}\n" in captured.out
    assert _count_generations(fresh_db) == 3


def test_collect_generations_refuses_when_the_orchestrator_is_unreachable(
    install: Install,
    fresh_db: str,
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A token but no answer: refused, nothing collected, never read as "no runs"."""
    _seed_three(install, fresh_db)
    token = tmp_path / "service.token"
    token.write_text("tok\n")
    monkeypatch.setenv(
        oaf_admin.MAINT_URL_ENV, url_for("oaf_maint", maint_password(install), fresh_db)
    )
    monkeypatch.setenv(cg.TOKEN_FILE_ENV, str(token))
    monkeypatch.setenv(cg.ORCHESTRATOR_URL_ENV, "http://127.0.0.1:9")
    assert oaf_admin.main(["collect-generations", "--yes", "--no-prompt"]) == 1
    assert "nothing collected: M09 could not answer" in capsys.readouterr().err
    assert _count_generations(fresh_db) == 3


@pytest.mark.asyncio
async def test_collect_generations_asks_the_orchestrator_and_keeps_what_its_runs_use(
    install: Install, fresh_db: str, owner: AsyncEngine, su: psycopg.Connection, tmp_path: Any
) -> None:
    """M09 answers over its internal listener as the api identity; a generation an unfinished
    run names is kept, the unused one is collected."""
    g1, g2, g3 = await _three(owner)
    token = tmp_path / "service.token"
    token.write_text("tok-api\n")
    seen: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"items": [g1]})

    runs, client = cg.run_generations_from(
        {cg.TOKEN_FILE_ENV: str(token), cg.ORCHESTRATOR_URL_ENV: "http://orchestrator:9000"},
        transport=httpx.MockTransport(answer),
    )
    out = io.StringIO()
    try:
        found = await collect_generations(
            url_for("oaf_maint", maint_password(install), fresh_db), yes=True, out=out, runs=runs
        )
    finally:
        await client.aclose()
    assert found.collected == (g2,)
    assert set(_stored(su)) == {g1, g3}
    assert f"kept: {g1} (" in out.getvalue()
    assert [str(r.url) for r in seen] == [
        "http://orchestrator:9000/internal/m09/v1/generations_in_use"
    ]
    assert seen[0].headers["authorization"] == "Service tok-api"
