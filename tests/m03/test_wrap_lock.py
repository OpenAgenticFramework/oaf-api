# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Wraps and activation serialise on ``vault_state`` (ADR 0016 point 3b; architecture section 8).

Each tenant-key row takes its ``wrap_seq`` inside the locked region (the column default, drawn by
the insert that follows the ``FOR SHARE`` lock), and an activation takes its own from the same
sequence under ``FOR UPDATE``. So the master key active at a row's sequence number is the one it
must be wrapped under.
"""

import asyncio

from sqlalchemy import text

from tests.m03.harness import RealVaultHarness

N = 200


async def test_wraps_ordered_by_sequence_taken_inside_locked_region(
    harness: RealVaultHarness,
) -> None:
    first = await harness.active_master_key()
    rows = [await harness.lifecycle_row(op="create", target="", by="setup") for _ in range(N)]
    gate = asyncio.Semaphore(8)  # a stream of wraps, so some are in flight during the activation
    # Both keys are used by construction, never by timing: some wraps have committed before the
    # activation starts, and the held half starts only after it has committed. Polling a row count
    # and then activating left a window in which the whole stream (well under a second) could
    # finish first, so every wrap used the first key and the race was never exercised.
    landed, activated = asyncio.Event(), asyncio.Event()
    done = 0

    async def wrap(row: str, *, held: bool) -> None:
        nonlocal done
        if held:
            await activated.wait()
        async with gate:
            await harness.vault.create_tenant_key_for(None, row)
        if not held:
            done += 1
            if done >= N // 10:
                landed.set()

    early, late = rows[: N // 2], rows[N // 2 :]
    wraps = [asyncio.create_task(wrap(r, held=False)) for r in early]
    wraps += [asyncio.create_task(wrap(r, held=True)) for r in late]
    try:
        await asyncio.wait_for(landed.wait(), timeout=60)
        second = await harness.activate_new_master_key()
    finally:
        activated.set()  # never leave the held half waiting, or gather would hang on a failure
    await asyncio.gather(*wraps)

    async with harness.rooted() as conn:
        keys = (
            await conn.execute(
                text(
                    # The first key comes from A111, which draws no activation sequence (the
                    # column is this test's, not the contract's): it sorts first.
                    "SELECT key_id, activation_seq FROM m03_vault.master_keys "
                    "ORDER BY activation_seq NULLS FIRST"
                )
            )
        ).all()
        stored = (
            await conn.execute(
                text("SELECT wrap_seq, master_key_id FROM m03_vault.tenant_keys ORDER BY wrap_seq")
            )
        ).all()
    assert [k.key_id for k in keys] == [first, second]
    switch = keys[1].activation_seq

    def active_at(seq: int) -> str:
        return first if seq < switch else second

    assert len(stored) == N
    assert [s.master_key_id for s in stored] == [active_at(s.wrap_seq) for s in stored]
    used = {s.master_key_id for s in stored}
    assert used == {first, second}, f"no overlap with the activation: {used}"
