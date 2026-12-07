# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Master-key rotation under concurrent reads, and the wrap that must never be stored
(oaf-api#119).

**The trap this file exists to avoid.** The 2026-10-28 spike recorded that a rotation test with too
little overlap passes for the wrong reason: a rotation that finishes before the readers start has
``failed_reads == 0`` because nothing read during it, which is the same number a correct rotation
produces. So ``overlap_reads`` is asserted to be over a thousand, and it is counted by the readers
themselves rather than inferred from timing — a read counts as overlapping only when it completed
while the rotation held an unfinished batch.

The second test is the security half. ``rewrap_tenant_key`` (A115) and ``rewrap_installation_key``
(A116) take a new wrap of a data key; nothing in the database can tell whether that blob opens to
the same data key as the old one, because the definer sees two opaque byte strings. If a wrong wrap
is stored, the row survives the rotation, the guard stays green, and the secret becomes unreadable
at the moment the old master key is destroyed — far from the cause. So the pass unwraps the new blob
and compares the result against the old data key in constant time **before** the definer is called,
and a mismatch is never stored.
"""

import asyncio
import hmac
from dataclasses import dataclass
from datetime import timedelta

import pytest
from oaf_kernel.contracts.m03_vault import SecretValue
from oaf_kernel.errors import ApiError
from pydantic import SecretStr
from sqlalchemy import text

from oaf_api.m03_vault import rotation
from tests.m03.harness import RealVaultHarness

pytestmark = pytest.mark.asyncio

TENANTS = 300
READERS = 8
PERIOD = timedelta(days=365)


async def _wrapped_deks(harness: RealVaultHarness) -> dict[tuple[str, int], bytes]:
    """Every tenant key's wrapped data key, read as the root identity.

    Read directly because the point is the bytes on disk: a harness accessor that re-derived them
    would be reading through the same code path the rotation uses, and could not show that the row
    was left alone.
    """
    async with harness.rooted() as conn:
        rows = await conn.execute(
            text("SELECT tenant_id, key_version, wrapped_dek FROM m03_vault.tenant_keys")
        )
        return {(str(r.tenant_id), r.key_version): bytes(r.wrapped_dek) for r in rows}


def _secret(value: str) -> SecretValue:
    """An installation secret's value, built as the rest of this suite builds one."""
    return SecretValue(kind="api_key", fields={"api_key": SecretStr(value)})


def _rotations(harness: RealVaultHarness) -> rotation.Rotations:
    """The real ``Rotations`` over the harness's own engines, built as the process builds it."""
    return rotation.Rotations(
        app=harness.app,
        service=harness.service,
        master=harness.master,
        rotation_period=PERIOD,
        clock=lambda: harness.now,
    )


@dataclass
class _Stats:
    """What the **readers** observed, plus the one fact measured after the rotation.

    Kept apart from what the rotation reports about itself, on purpose: a rotation that counted how
    many reads overlapped it would be asserting a fact about callers it does not control, and a
    test reading that number out of the thing under test could not fail. ``RotationStats``
    deliberately carries no such field — the first draft of this file asserted
    ``stats.overlap_reads`` against the rotation's own return, which is that shape exactly.
    """

    attempted: int = 0
    failed_reads: int = 0
    overlap_reads: int = 0
    rows_on_old_key: int = -1


async def test_master_rotation_with_concurrent_reads_has_zero_failed_reads(
    harness: RealVaultHarness,
) -> None:
    """Eight readers against three hundred tenants, reading throughout the rotation.

    Asserts the three numbers the issue names, and the first of them is the one that gives the
    other two meaning: without ``overlap_reads > 1000`` this test passes on a rotation that never
    overlapped a single read.
    """
    tenants = [await harness.tenant_with_key() for _ in range(TENANTS)]
    before = await harness.tenant_key_master_ids()
    old_key = await harness.active_master_key()
    assert {key for (_t, _v), key in before.items()} == {old_key}, before

    stats = _Stats()
    rotating = asyncio.Event()
    finished = asyncio.Event()

    async def reader(seed: int) -> None:
        index = seed
        while not finished.is_set():
            tenant = tenants[index % len(tenants)]
            index += READERS
            stats.attempted += 1
            mid_rotation = rotating.is_set() and not finished.is_set()
            try:
                opened = await harness.tenant_key_opens(tenant)
            except Exception:  # noqa: BLE001 - any failure is a failed read, which is the subject
                stats.failed_reads += 1
                continue
            if not opened:
                stats.failed_reads += 1
                continue
            if mid_rotation:
                stats.overlap_reads += 1
            await asyncio.sleep(0)

    readers = [asyncio.create_task(reader(i)) for i in range(READERS)]
    try:
        rotating.set()
        operator = await harness.operator()
        result = await _rotations(harness).run_master_rotation(operator)
    finally:
        finished.set()
        await asyncio.gather(*readers)

    stats.rows_on_old_key = result.rows_on_old_key
    assert stats.overlap_reads > 1000, (
        f"only {stats.overlap_reads} of {stats.attempted} reads overlapped the rotation, so zero "
        "failures would prove nothing about reading during one"
    )
    assert stats.failed_reads == 0, f"{stats.failed_reads} of {stats.attempted} reads failed"
    assert stats.rows_on_old_key == 0, result
    assert result.damaged_rows == 0, result

    after = await harness.tenant_key_master_ids()
    new_key = await harness.active_master_key()
    assert new_key != old_key
    assert {key for (_t, _v), key in after.items()} == {new_key}, after
    # Both rows, in one assertion: every tenant key moved to the new master key AND still opens.
    # A pass that rewrote the wrap without preserving the data key satisfies the first and fails
    # the second, and only the pair distinguishes them.
    for tenant in tenants[:20]:
        assert await harness.tenant_key_opens(tenant), tenant


async def test_a_wrap_that_opens_to_another_data_key_is_never_stored(
    harness: RealVaultHarness,
) -> None:
    """The row is left exactly as it was, and the rotation reports the row as damaged.

    This is the defect that survives every shape check: the definer takes two opaque blobs and
    cannot compare them, the guard pins the definer's signature and body rather than its arguments,
    and the row reads as rotated until the old key is destroyed.
    """
    tenant = await harness.tenant_with_key()
    old_ids = await harness.tenant_key_master_ids()
    before = await _wrapped_deks(harness)

    operator = await harness.operator()
    rotations = _rotations(harness)

    # A wrap of different data key bytes, sealed under the new master key so it decrypts cleanly
    # and yields the wrong plaintext -- not a corrupt blob, which a decrypt error would catch.
    with rotations.substituted_wrap(lambda _data_key: b"\x00" * 32):
        stats = await rotations.run_master_rotation(operator)

    assert stats.damaged_rows >= 1, stats
    # Both halves of the row, asserted together: a pass that rewrote the wrap without moving the
    # key id satisfies the second alone, and one that moved the id without rewriting satisfies the
    # first. Only the pair says the row is untouched.
    assert await _wrapped_deks(harness) == before, "a bad wrap was stored"
    assert await harness.tenant_key_master_ids() == old_ids, "the row was moved to the new key"
    # And the old key stays alive, because a row still references it.
    assert await harness.tenant_key_opens(tenant), "the row no longer opens under the old key"


def test_the_data_key_check_goes_through_the_constant_time_comparison(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The mechanism, not the outcome.

    A rotation comparing with ``==`` passes both tests above — the equality is right, the timing is
    what leaks — so no behavioural assertion can tell the two apart. This replaces the comparison
    and requires that it was the one called, in both directions, which fails if anybody inlines an
    ``==`` later.

    The first version of this test asserted ``__wrapped__ is hmac.compare_digest`` **or** the
    behaviour, and the ``or`` made it pass whatever the implementation did.
    """
    calls: list[tuple[bytes, bytes]] = []
    real = hmac.compare_digest  # captured BEFORE the patch, or the spy calls itself for ever

    def spy(a: bytes, b: bytes) -> bool:
        calls.append((a, b))
        return real(a, b)

    monkeypatch.setattr(rotation.hmac, "compare_digest", spy)
    assert rotation._same_data_key(b"a" * 32, b"a" * 32) is True
    assert rotation._same_data_key(b"a" * 32, b"b" * 32) is False
    assert len(calls) == 2, "the comparison did not go through compare_digest"


async def test_rotation_progress_counts_what_is_off_the_active_key(
    harness: RealVaultHarness,
) -> None:
    """A122 through both logins, and a number that moves.

    A progress read that returned zero on a clean installation would pass a test asserting zero,
    so this puts rows off the active key first and requires the count to see them, then requires it
    to fall back to zero after the rotation. Both logins, because the route reads as the operator
    and the scheduled job as the service login.
    """
    tenants = [await harness.tenant_with_key() for _ in range(3)]
    operator = await harness.operator()
    rotations = _rotations(harness)

    clean = await rotations.rotation_counts(operator)
    assert clean.tenant_keys_off_active == 0, clean
    assert clean.active_key_id == await harness.active_master_key()

    # Move the active master key without re-wrapping: every tenant key is now off it.
    await harness.activate_new_master_key()
    behind = await rotations.rotation_counts(operator)
    assert behind.tenant_keys_off_active == len(tenants), behind
    # The same answer through the service login, which is the one the scheduled job uses.
    as_service = await rotations.rotation_counts(None)
    assert as_service.tenant_keys_off_active == behind.tenant_keys_off_active

    assert await harness.rewrap_rows_onto_active() >= len(tenants)
    after = await rotations.rotation_counts(operator)
    assert after.tenant_keys_off_active == 0, after


async def test_rotating_the_installation_key_re_encrypts_its_secrets(
    harness: RealVaultHarness,
) -> None:
    """A new installation data key, every secret re-encrypted, and every secret still readable.

    The readability assertion is the one that matters: a pass that moved ``key_version`` without
    producing a ciphertext the new key opens satisfies "nothing is off the active version" and has
    destroyed the values. Both are asserted.
    """
    operator = await harness.operator()
    secret_id = await harness.vault.store_installation_secret(
        operator, "smtp-password", "smtp", _secret("hunter2")
    )
    before = await harness.vault.read_installation_secret(secret_id)
    assert before.fields["api_key"].get_secret_value() == "hunter2"

    rotations = _rotations(harness)
    stats = await rotations.run_installation_rotation(operator)

    assert stats.damaged_rows == 0, stats
    assert stats.rewrapped >= 1, stats
    assert stats.rows_on_old_key == 0, stats
    # The value survived, which is what re-encryption has to mean.
    after = await harness.vault.read_installation_secret(secret_id)
    assert after.fields["api_key"].get_secret_value() == "hunter2"
    # And it is on the new version, so the two halves agree rather than one of them.
    progress = await rotations.rotation_counts(operator)
    assert progress.installation_secrets_off_active == 0, progress


async def test_an_installation_secret_that_re_encrypts_wrong_is_never_written(
    harness: RealVaultHarness,
) -> None:
    """The destructive case, which has no second chance.

    A master rotation that stores a bad wrap loses a data key while the ciphertext stays intact. A
    re-encryption that stores a bad ciphertext has **overwritten the value**, so there is nothing
    to recover from. The verification therefore has to happen before A119, and this plants exactly
    that: a sealed value whose plaintext differs from what it came from.
    """
    operator = await harness.operator()
    secret_id = await harness.vault.store_installation_secret(
        operator, "smtp-password", "smtp", _secret("hunter2")
    )
    rotations = _rotations(harness)

    real_seal = rotation.crypto.seal

    def wrong(key: bytes, _plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
        # Sealed properly, so it decrypts cleanly -- and to the wrong plaintext, which is the only
        # failure the definer cannot see.
        return real_seal(key, b"not the secret", aad)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(rotation.crypto, "seal", wrong)
        stats = await rotations.run_installation_rotation(operator)

    assert stats.damaged_rows >= 1, stats
    assert stats.rewrapped == 0, stats
    # The value is untouched and still readable under its original version.
    value = await harness.vault.read_installation_secret(secret_id)
    assert value.fields["api_key"].get_secret_value() == "hunter2"


# --- the scheduled rotation, the contract's progress, and the refusals (oaf-api#119) -------------


async def test_scheduled_rotation_makes_no_key_until_one_is_due(
    harness: RealVaultHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Not due: ``None``, and **no key was created** -- not merely none left behind.

    A run that created a key and removed it on A112's refusal would leave the volume looking the
    same, so the volume is not the assertion: the store's ``create_key`` is. On a hosted install
    each such call is a KMS key made and scheduled for deletion, every day.
    """
    await harness.tenant_with_key()
    rotations = _rotations(harness)
    made: list[str] = []
    real_create = harness.master.create_key

    def counting() -> str:
        key_id = real_create()
        made.append(key_id)
        return key_id

    monkeypatch.setattr(harness.master, "create_key", counting)
    first = await harness.active_master_key()
    files = await harness.key_volume_files()

    assert await rotations.run_scheduled_master_rotation() is None
    assert made == [], "a key was created for a rotation that was not due"
    assert await harness.key_volume_files() == files
    assert await harness.active_master_key() == first

    # Control: once due, the same call does rotate, so the None above was "not due", not "broken".
    await harness.advance(PERIOD + timedelta(days=1))
    progress = await rotations.run_scheduled_master_rotation()
    assert progress is not None and (progress.kind, progress.rows_left) == ("master", 0)
    assert len(made) == 1 and await harness.active_master_key() == made[0]


async def test_the_new_key_falls_due_one_rotation_period_after_activation(
    harness: RealVaultHarness,
) -> None:
    """A113's second argument is P. Passing the retention there instead made the new key due 35
    days later rather than a year, and every test above still passed: the rotation itself is
    unaffected, only the date of the next one moves."""
    await harness.tenant_with_key()
    progress = await _rotations(harness).start_master_rotation(await harness.operator())
    assert progress.rows_left == 0
    async with harness.rooted() as conn:
        row = (
            await conn.execute(
                text(
                    "SELECT k.rotation_due_at - k.activated_at AS period "
                    "FROM m03_vault.master_keys k JOIN m03_vault.vault_state s "
                    "ON s.active_key_id = k.key_id"
                )
            )
        ).one()
    assert row.period == PERIOD, row.period


async def test_the_scheduled_run_resumes_an_unfinished_pass(harness: RealVaultHarness) -> None:
    """Rows left on a retired key (a process stopped mid-pass) are re-wrapped by the next run,
    which reports them, and the key it resumes onto is the active one -- no new key is made."""
    tenants = [await harness.tenant_with_key() for _ in range(3)]
    new_key = await harness.activate_new_master_key()  # activation without the pass
    rotations = _rotations(harness)

    behind = await rotations.rotation_progress()
    assert behind is not None and behind.kind == "master"
    assert behind.rows_left >= len(tenants), behind

    resumed = await rotations.run_scheduled_master_rotation()
    assert resumed is not None and (resumed.kind, resumed.rows_left) == ("master", 0), resumed
    assert await harness.active_master_key() == new_key
    assert set((await harness.tenant_key_master_ids()).values()) == {new_key}
    for tenant in tenants:
        assert await harness.tenant_key_opens(tenant), tenant
    assert await rotations.rotation_progress() is None


async def test_progress_is_none_when_idle_and_reported_while_a_pass_runs(
    harness: RealVaultHarness,
) -> None:
    """The contract's ``rotation_progress``: ``None`` with nothing to do, and the rotation's own
    numbers while one is running -- observed from inside the pass, so the second half cannot pass
    by reading after the rotation finished."""
    for _ in range(3):
        await harness.tenant_with_key()
    rotations = _rotations(harness)
    assert await rotations.rotation_progress() is None

    seen: list[object] = []
    real_rewrap = rotations._rewrap_one

    async def observing(active: str, row: object, stats: rotation.RotationStats) -> None:
        seen.append(await rotations.rotation_progress())
        await real_rewrap(active, row, stats)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(rotations, "_rewrap_one", observing)
        done = await rotations.start_master_rotation(await harness.operator())

    assert seen, "the pass re-wrapped nothing"
    assert all(p is not None and p.kind == "master" for p in seen), seen
    assert seen[0].rows_left > 0  # type: ignore[union-attr]
    assert done.rows_left == 0
    assert await rotations.rotation_progress() is None


async def test_a_refused_operator_rotation_leaves_no_key_file(harness: RealVaultHarness) -> None:
    """A112 refuses while rows are off the active key; the key file made for it is removed, since
    no row names it and nothing ever will."""
    await harness.tenant_with_key()
    await harness.activate_new_master_key()
    files = await harness.key_volume_files()
    with pytest.raises(ApiError) as refused:
        await _rotations(harness).start_master_rotation(await harness.operator())
    assert refused.value.code == "vault.rotation_in_progress"
    assert await harness.key_volume_files() == files


async def test_the_service_login_rotates_the_installation_key_with_an_explicit_version(
    harness: RealVaultHarness,
) -> None:
    """``rotate_installation_key(None)``: A117 under M3's service login, the value survives."""
    operator = await harness.operator()
    secret_id = await harness.vault.store_installation_secret(
        operator, "smtp-password", "smtp", _secret("hunter2")
    )
    progress = await _rotations(harness).rotate_installation_key(None)
    assert (progress.kind, progress.rows_left, progress.damaged_rows) == ("installation", 0, 0)
    assert set(await harness.installation_key_master_ids()) == {1, 2}
    assert (await harness.installation_secret_versions())[secret_id] == 2
    value = await harness.vault.read_installation_secret(secret_id)
    assert value.fields["api_key"].get_secret_value() == "hunter2"


async def test_the_service_login_reads_the_installation_version_through_a122(
    harness: RealVaultHarness,
) -> None:
    """The service login cannot read ``vault_state``, and A122 gives it the one number it needs.

    Both halves, because either alone proves nothing: a test asserting only the second would pass
    if the table were simply granted to class V, which is the widening the contract refuses.
    """
    assert await harness.role_can_select("oaf_vault_service", "m03_vault.vault_state") is False
    async with harness.rooted() as conn:
        actual = (
            await conn.execute(
                text("SELECT active_installation_key_version FROM m03_vault.vault_state")
            )
        ).scalar_one()
    rotations = _rotations(harness)
    assert (await rotations.rotation_counts(None)).active_installation_key_version == actual
    await rotations.rotate_installation_key(None)
    assert (await rotations.rotation_counts(None)).active_installation_key_version == actual + 1


async def _every_installation_key_opens(harness: RealVaultHarness) -> dict[int, bool]:
    """Each installation key version, and whether its wrap opens under the AAD of its version."""
    async with harness.rooted() as conn:
        rows = list(
            await conn.execute(
                text(
                    "SELECT key_version, master_key_id, wrapped_dek "
                    "FROM m03_vault.installation_keys"
                )
            )
        )
    opens: dict[int, bool] = {}
    for row in rows:
        try:
            harness.master.unwrap(
                row.master_key_id,
                bytes(row.wrapped_dek),
                rotation.crypto.installation_key_aad(row.key_version),
            )
            opens[row.key_version] = True
        except rotation.crypto.Unopenable:
            opens[row.key_version] = False
    return opens


async def test_two_installation_rotations_racing_never_store_a_key_bound_to_another_version(
    harness: RealVaultHarness,
) -> None:
    """Both callers read the same version and wrap a key for the next one before either commits.

    The first wins. The second's A117 refuses its now-stale version, it re-reads and goes again,
    and **every installation key version still opens under the AAD of its own number** -- the
    assertion a derived version fails: there the second wrap, bound to N+1, is stored as N+2 and
    the active installation key opens for nobody.

    No installation secrets, on purpose: with one, A117's "secrets still on an older version"
    refusal would turn the second caller away for a different reason, and the test would pass
    under the derived design too.
    """
    first, second = _rotations(harness), _rotations(harness)
    both_read = asyncio.Barrier(2)

    def held(rotations: rotation.Rotations) -> None:
        real = rotations.rotation_counts
        calls = 0

        async def counts(ctx: object = None) -> rotation.RotationCounts:
            nonlocal calls
            calls += 1
            got = await real(ctx)  # type: ignore[arg-type]
            if calls == 1:
                await both_read.wait()  # neither prepares a wrap until both have read
            return got

        rotations.rotation_counts = counts  # type: ignore[method-assign]

    held(first)
    held(second)
    results = await asyncio.gather(
        first.run_installation_rotation(None), second.run_installation_rotation(None)
    )

    # Both rotations happened -- the loser re-read and rotated again -- and each key opens.
    assert sorted(r.new_key_id for r in results) == ["installation/v2", "installation/v3"]
    opens = await _every_installation_key_opens(harness)
    assert opens == {1: True, 2: True, 3: True}, opens
    assert (await first.rotation_counts(None)).active_installation_key_version == 3


async def test_an_installation_rotation_stopped_mid_pass_is_resumed(
    harness: RealVaultHarness,
) -> None:
    """A process stops after A117 and before its pass ends. A117 then refuses every new rotation
    (secrets remain on the older version), so without a resume the install could never rotate its
    installation key again. Both the next rotation and the scheduled run finish the pass."""
    operator = await harness.operator()
    ids = [
        await harness.vault.store_installation_secret(
            operator, f"s{i}", "smtp", _secret(f"value-{i}")
        )
        for i in range(3)
    ]
    crashing = _rotations(harness)

    async def stop(_stats: rotation.RotationStats) -> None:
        raise RuntimeError("the process stopped here")

    crashing._reencrypt_all = stop  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        await crashing.run_installation_rotation(operator)
    stuck = await _rotations(harness).rotation_counts(None)
    assert stuck.installation_secrets_off_active == len(ids), stuck
    assert stuck.active_installation_key_version == 2

    # The scheduled run (nothing master-side is due) finishes it, minting nothing new.
    resumed = await _rotations(harness).run_scheduled_master_rotation()
    assert resumed is not None, "the scheduled run did not resume the installation pass"
    assert (resumed.kind, resumed.rows_left, resumed.damaged_rows) == ("installation", 0, 0)
    after = await _rotations(harness).rotation_counts(None)
    assert (after.installation_secrets_off_active, after.active_installation_key_version) == (0, 2)
    for i, secret_id in enumerate(ids):
        value = await harness.vault.read_installation_secret(secret_id)
        assert value.fields["api_key"].get_secret_value() == f"value-{i}"

    # And the operator's path resumes the same way when it is the one that finds it stuck.
    again = _rotations(harness)
    again._reencrypt_all = stop  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        await again.run_installation_rotation(operator)  # activates v3, stops
    finished = await _rotations(harness).run_installation_rotation(operator)
    assert finished.rows_on_old_key == 0 and finished.new_key_id == "installation/v3"
    assert set(await harness.installation_key_master_ids()) == {1, 2, 3}


async def test_a_background_pass_that_fails_logs_its_type_and_no_parameters(
    harness: RealVaultHarness, caplog: pytest.LogCaptureFixture
) -> None:
    """``startMasterKeyRotation``'s pass runs in the background, so its failure is only a log line.

    A database error's text carries the statement and can carry its bound parameters -- here,
    wrapped keys -- and a traceback repeats that text. So the planted failure's message holds the
    bytes of a real wrap, and the log must name the type and hold none of them, in either form.
    """
    await harness.tenant_with_key()
    rotations = _rotations(harness)
    marker = b"\x9fplanted-wrap\x01" + rotation.crypto.new_data_key()

    class Planted(Exception):
        pass

    async def failing(_active: str, _row: object, _stats: rotation.RotationStats) -> None:
        raise Planted(f"[parameters: {marker!r} {marker.hex()}]")

    rotations._rewrap_one = failing  # type: ignore[method-assign]
    with caplog.at_level("DEBUG", logger="oaf_api.m03_vault.rotation"):
        await rotations.begin_master_rotation(await harness.operator())
        await asyncio.gather(*rotations._background)

    logged = [r for r in caplog.records if r.name == "oaf_api.m03_vault.rotation"]
    assert logged, "the failed pass logged nothing"
    text_logged = "\n".join(caplog.handler.format(r) for r in logged)
    assert "Planted" in text_logged
    assert marker.hex() not in text_logged and repr(marker) not in text_logged
    assert all(r.exc_info is None for r in logged), "a traceback carries the exception's text"
