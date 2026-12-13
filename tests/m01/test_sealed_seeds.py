# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M1's half of retiring an installation-key version (M03 OQ 7; oaf-api#360), on a real database
and M3's real seal.

What is here: the enrolment barrier against a rotation that lands between the seal and the write,
the report job's exclusive lock against a write holding the barrier, the re-seal of seeds on an
older version, and the whole retirement end to end through the internal listener -- rotate, M1's
job, M13's sweep, the destroy.

Each security property is a test that a planted violation makes fail, recorded in the PR: the
barrier storing the stale blob, the report counting without its lock, and the job overwriting a
seed replaced while it re-sealed.
"""

import asyncio
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from oaf_kernel.contracts.m03_vault import VaultInternalV1
from oaf_kernel.db.scope import no_tenant_transaction
from oaf_kernel.internal.http import internal_client
from oaf_kernel.testing.m03_vault import code_of, refusal
from pydantic import SecretStr
from sqlalchemy import text

from oaf_api.app import create_internal_app
from oaf_api.auth_app import _InternalSealing
from oaf_api.m01_identity import totp
from oaf_api.m01_identity.sealed_seeds import SeedReport, persist_seed
from oaf_api.m01_identity.two_factor import TwoFactorService
from oaf_api.m13_observability.email import QueuedEmail
from oaf_api.scheduler.jobs import retired_installation_key_schedule
from tests.dbsupport import Install
from tests.m02.harness import RealM02Harness
from tests.m03.harness import RealVaultHarness
from tests.m03.test_internal import AUTH_TOKEN, listener_settings, register_services

EMAIL = "ana@example.com"


class M3Seeds:
    """M3's real seal in M1's in-process shape, with a hook after each seal: the deterministic
    stand-in for whatever lands between a seal and its write."""

    def __init__(self, m03: RealVaultHarness) -> None:
        self._m03 = m03
        self.seals: list[int] = []
        self.after_seal: Callable[[int], Awaitable[None]] | None = None
        self.before_open: Callable[[], Awaitable[None]] | None = None

    async def seal_installation_value(self, purpose: Any, context: str, value: Any) -> bytes:
        sealed = await self._m03.real.seal_installation_value(purpose, context, value)
        self.seals.append(totp.key_version(sealed))
        if self.after_seal is not None:
            await self.after_seal(len(self.seals))
        return sealed

    async def open_installation_value(self, purpose: Any, context: str, sealed: bytes) -> Any:
        if self.before_open is not None:
            hook, self.before_open = self.before_open, None
            await hook()
        return await self._m03.real.open_installation_value(purpose, context, sealed)

    async def installation_scan_version(self) -> int:
        return await self._m03.real.installation_scan_version()

    async def report_sealed_values(self, owner: Any, counts: Any, *, scanned_version: int) -> None:
        await self._m03.real.report_sealed_values(owner, counts, scanned_version=scanned_version)


@pytest.fixture
async def world(install: Install, fresh_db: str, tmp_path: Path) -> AsyncIterator[RealM02Harness]:
    h = RealM02Harness(install, fresh_db, tmp_path / "master-keys")
    await h.start()
    vault = M3Seeds(h.m03)
    # M1 over M3's real seal: planted seeds and enrolment both go through it.
    h.m01.vault = vault
    h.m01.two_factor = TwoFactorService(
        h.m01.auth_engine, totp.SeedStore(vault), h.m01.ordered_audit, h.m01.sessions
    )
    try:
        yield h
    finally:
        await h.close()


async def _signed_in(h: RealM02Harness) -> Any:
    """A real session for ``EMAIL``, a viewer of a tenant M2 knows."""
    await h.m01.member(EMAIL, await h.seed_tenant("A"), "viewer")
    return await h.m01.login(EMAIL)


def _vault(h: RealM02Harness) -> M3Seeds:
    vault: M3Seeds = h.m01.vault
    return vault


def _report(h: RealM02Harness) -> SeedReport:
    return SeedReport(h.m01.auth_engine, totp.SeedStore(_vault(h)))


def _stored(h: RealM02Harness, email: str = EMAIL) -> tuple[bytes, int]:
    row = h.su.execute(
        "SELECT f.sealed_seed, f.installation_key_version FROM m01_identity.two_factor f "
        "JOIN m01_identity.users u ON u.id = f.user_id WHERE lower(u.email) = lower(%s)",
        (email,),
    ).fetchone()
    assert row is not None
    return bytes(row[0]), int(row[1])


def _user_uuid(h: RealM02Harness, email: str = EMAIL) -> uuid.UUID:
    row = h.su.execute("SELECT id FROM m01_identity.users WHERE email = %s", (email,)).fetchone()
    assert row is not None
    return uuid.UUID(str(row[0]))


async def _m13_reports(h: RealM02Harness) -> None:
    """M13's production sweep, over an empty queue: it reports holding nothing."""
    email = QueuedEmail(h.m03.app, h.m03.real, None, None)  # type: ignore[arg-type]
    assert await email.report_sealed_links() == 0


async def _destroy(h: RealM02Harness) -> int:
    """The production maintenance job: the number of retired versions it destroyed."""
    return await retired_installation_key_schedule(h.m03.rotations, h.m03.lifecycle).run()


async def _versions(h: RealM02Harness) -> list[int]:
    async with h.m03.rooted() as conn:
        rows = await conn.execute(text("SELECT key_version FROM m03_vault.installation_keys"))
        return sorted(r[0] for r in rows)


async def test_a_late_enrolment_write_is_resealed_never_stored_on_the_retired_version(
    world: RealM02Harness,
) -> None:
    """The race of the done-when. The seal reads version 1; then the rotation commits, M1's job
    reports from a scan at version 2, M13 reports, and the destroy deletes version 1 -- all before
    the enrolment's write. The barrier at the write sees version 2 active and seals the seed again,
    so what is stored names version 2, opens, and confirms with the user's code."""
    h = world
    vault = _vault(h)
    op = await h.m03.operator()
    session = await _signed_in(h)

    async def everything_lands(n: int) -> None:
        if n != 1:
            return
        await h.m03.vault.rotate_installation_key(op)
        outcome = await _report(h).once()
        assert (outcome.scanned_version, outcome.counts) == (2, {})
        await _m13_reports(h)
        assert await _destroy(h) == 1

    vault.after_seal = everything_lands
    enrollment_id = await h.m01.start_two_factor(session)
    vault.after_seal = None

    assert vault.seals == [1, 2]
    assert await _versions(h) == [2]
    sealed, column = _stored(h)
    assert (totp.key_version(sealed), column) == (2, 2)
    # The stored seed is the one in the QR code: the user's code confirms it.
    await h.m01.confirm_two_factor(session, enrollment_id, h.m01.totp(EMAIL))
    assert (await h.m01.current_user(session))["two_factor_enrolled"]


async def test_the_report_waits_for_a_write_that_holds_the_barrier(world: RealM02Harness) -> None:
    """A write that passed the barrier on version 1 and has not committed when the rotation lands.
    The report's exclusive lock waits for it, so the count sees the seed on version 1 and the
    destroy stays refused. Without the lock the count would miss the uncommitted row, report 0,
    and the destroy would delete the key that seed is sealed under."""
    h = world
    op = await h.m03.operator()
    await h.m01.user(EMAIL)
    user = _user_uuid(h)
    seeds = totp.SeedStore(_vault(h))
    seed = totp.new_seed()
    sealed = await seeds.seal(user, seed)
    report = _report(h)

    async with no_tenant_transaction(h.m01.auth_engine) as conn:
        held = await persist_seed(conn, seeds, user, seed, sealed)
        assert held == sealed  # version 1 is active: no re-seal
        await conn.execute(
            text(
                "INSERT INTO m01_identity.two_factor (user_id, sealed_seed, "
                "installation_key_version) VALUES (:u, :s, 1)"
            ),
            {"u": user, "s": held},
        )
        await h.m03.vault.rotate_installation_key(op)
        counting = asyncio.create_task(report._count())
        await asyncio.sleep(1.0)
        assert not counting.done(), "the count ran while a write held the barrier"
    scanned, counts = await asyncio.wait_for(counting, timeout=10)
    assert (scanned, counts) == (2, {1: 1})

    await totp.SeedStore(_vault(h)).report(counts, scanned_version=scanned)
    await _m13_reports(h)
    assert await _destroy(h) == 0
    refused = await refusal(h.m03.vault.destroy_retired_installation_key(op, 1))
    assert refused.details == {"pending": {"m01": 1}}

    # The next run re-seals it, reports 0, and the destroy goes through; the seed still opens.
    outcome = await report.once()
    assert (outcome.resealed, outcome.scanned_version, outcome.counts) == (1, 2, {2: 1})
    assert await _destroy(h) == 1
    opened = await seeds.open(user, _stored(h)[0])
    assert opened.get_secret_value() == seed.get_secret_value()


async def test_the_job_reseals_seeds_on_a_retired_version_and_they_keep_working(
    world: RealM02Harness,
) -> None:
    """An enrolled user who never signs in still releases the old version: the job seals the same
    seed again under the active version, and the code from the user's app is admitted after it."""
    h = world
    op = await h.m03.operator()
    await h.m01.user(EMAIL, two_factor=True)
    await h.m01.user("bo@example.com", two_factor=True)
    before = _stored(h)[0]
    assert totp.key_version(before) == 1
    await h.m03.vault.rotate_installation_key(op)

    outcome = await _report(h).once()

    assert (outcome.resealed, outcome.unopenable) == (2, 0)
    assert (outcome.scanned_version, outcome.counts) == (2, {2: 2})
    for email in (EMAIL, "bo@example.com"):
        sealed, column = _stored(h, email)
        assert (totp.key_version(sealed), column) == (2, 2)
    opened = await totp.SeedStore(_vault(h)).open(_user_uuid(h), _stored(h)[0])
    assert opened.get_secret_value() == h.m01.seeds[EMAIL]
    await _m13_reports(h)
    assert await _destroy(h) == 1
    # A second run has nothing to re-seal and reports the same.
    again = await _report(h).once()
    assert (again.resealed, again.counts) == (0, {2: 2})


async def test_a_seed_replaced_while_the_job_reseals_it_is_not_overwritten(
    world: RealM02Harness,
) -> None:
    """A new enrolment start replaces a pending seed between the job's read and its write. The
    job's write is conditional on the blob it read, so the new seed stays and the old one is not
    written back over it."""
    h = world
    op = await h.m03.operator()
    session = await _signed_in(h)
    await h.m01.start_two_factor(session)
    await h.m03.vault.rotate_installation_key(op)
    replaced: list[bytes] = []

    async def a_new_start() -> None:
        await h.m01.start_two_factor(session)
        replaced.append(_stored(h)[0])

    _vault(h).before_open = a_new_start
    outcome = await _report(h).once()

    assert outcome.resealed == 0
    assert _stored(h)[0] == replaced[0]
    assert totp.key_version(replaced[0]) == 2
    assert outcome.counts == {2: 1}


async def test_a_seed_that_does_not_open_keeps_its_version_held(world: RealM02Harness) -> None:
    """A blob moved into another user's row does not open for that user, so it cannot be sealed
    again. It stays counted on its version and the destroy stays refused: failing closed."""
    h = world
    op = await h.m03.operator()
    await h.m01.user(EMAIL, two_factor=True)
    await h.m01.user("bo@example.com", two_factor=True)
    await h.m01.move_totp(EMAIL, "bo@example.com")
    await h.m03.vault.rotate_installation_key(op)

    outcome = await _report(h).once()

    assert (outcome.resealed, outcome.unopenable) == (1, 1)
    assert outcome.counts == {1: 1, 2: 1}
    await _m13_reports(h)
    assert await _destroy(h) == 0
    refused = await refusal(h.m03.vault.destroy_retired_installation_key(op, 1))
    assert refused.details == {"pending": {"m01": 1}}


async def test_seeds_that_do_not_open_never_starve_a_valid_one_behind_them(
    world: RealM02Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """More damaged rows than one page, all ordered before a valid seed: the walk pages past them
    and the valid seed is still re-sealed in the same run. The page is shrunk to 3 so that 4
    damaged rows stand in for 500+; the walk is the same code either way."""
    from oaf_api.m01_identity import sealed_seeds

    monkeypatch.setattr(sealed_seeds, "RESEAL_BATCH", 3)
    h = world
    op = await h.m03.operator()
    emails = [f"u{i}@example.com" for i in range(5)]
    for email in emails:
        await h.m01.user(email, two_factor=True)
    ordered = sorted(emails, key=lambda e: _user_uuid(h, e))
    valid = ordered[-1]
    # Every row before the valid one holds the valid user's blob, which opens for nobody else.
    blob = _stored(h, valid)[0]
    for email in ordered[:-1]:
        h.su.execute(
            "UPDATE m01_identity.two_factor SET sealed_seed = %s WHERE user_id = %s",
            (blob, _user_uuid(h, email)),
        )
    await h.m03.vault.rotate_installation_key(op)

    outcome = await _report(h).once()

    assert (outcome.resealed, outcome.unopenable) == (1, 4)
    assert totp.key_version(_stored(h, valid)[0]) == 2
    assert outcome.counts == {1: 4, 2: 1}


@asynccontextmanager
async def _over_the_listener(m03: RealVaultHarness) -> AsyncIterator[_InternalSealing]:
    """``oaf-auth``'s production adapter over the production internal listener, with only the
    network replaced by an in-process transport."""
    await register_services(m03)
    app = create_internal_app(listener_settings(m03))
    async with app.router.lifespan_context(app):
        contract: Any = VaultInternalV1
        client = internal_client(
            contract,
            "http://internal.test",
            SecretStr(AUTH_TOKEN),
            transport=httpx.ASGITransport(app=app),
        )
        try:
            yield _InternalSealing(client)
        finally:
            await client.aclose()


async def test_rotate_then_m1_job_then_m13_sweep_then_destroy_through_the_listener(
    world: RealM02Harness,
) -> None:
    """The end-to-end case of the issue. Every M3 call M1 makes -- the open and seal of the
    re-seal, the scan version, the report -- goes over the internal listener as ``oaf-auth``."""
    h = world
    op = await h.m03.operator()
    await h.m01.user(EMAIL, two_factor=True)
    await h.m03.vault.rotate_installation_key(op)
    # Before M1 has reported, the destroy is refused for it.
    await _m13_reports(h)
    assert await _destroy(h) == 0

    async with _over_the_listener(h.m03) as sealing:
        outcome = await SeedReport(h.m01.auth_engine, totp.SeedStore(sealing)).once()
        assert (outcome.resealed, outcome.scanned_version, outcome.counts) == (1, 2, {2: 1})
        # The adapter refuses to send a report as anyone but M1.
        assert await code_of(sealing.report_sealed_values("m13", {}, scanned_version=2)) == (
            "platform.unavailable"
        )

    await _m13_reports(h)
    assert await _destroy(h) == 1
    assert await _versions(h) == [2]
    opened = await totp.SeedStore(_vault(h)).open(_user_uuid(h), _stored(h)[0])
    assert opened.get_secret_value() == h.m01.seeds[EMAIL]
