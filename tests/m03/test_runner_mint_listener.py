# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The runner's mint over the listener beyond the suite's names (oaf-kernel#185): the minted value
is in no log record of either side, and no idempotency row keeps it.

``mint_for_run`` is declared ``returns_secret``: the adapter sends the value unmasked and keeps no
stored answer, and neither request nor response is logged (ADR 0020 amendment 7). The suite checks
the value is not in the answer's ``repr``; this checks every record the call produced, at DEBUG,
on every logger, and the two idempotency tables.
"""

import logging
from collections.abc import AsyncIterator

import pytest
from oaf_kernel.contracts.m03_vault import MintForRun
from oaf_kernel.db import bind_credential
from oaf_kernel.internal.idempotency import IDEMPOTENCY_TABLE, INSTALLATION_TABLE
from sqlalchemy import text

from oaf_api.db.guard.manifest import IDEMPOTENCY_SCHEMA
from tests.m03.harness import RealVaultHarness
from tests.m03.runner_harness import RealRunnerMintHarness

PLANTED = "tok-per-run-PLANTED-185-mint-value-0123456789"


@pytest.fixture
async def runner(harness: RealVaultHarness) -> AsyncIterator[RealRunnerMintHarness]:
    h = RealRunnerMintHarness(harness)
    try:
        yield h
    finally:
        await h.close()


async def test_the_minted_value_is_logged_nowhere_and_stored_nowhere(
    runner: RealRunnerMintHarness, caplog: pytest.LogCaptureFixture
) -> None:
    run = await runner.run_context(await runner.tenant_with_key())
    connection = await runner.bind_connection(run)
    runner.h.reach.next_token = PLANTED
    caplog.set_level(logging.DEBUG)
    with bind_credential(run):
        minted = await runner.internal().mint_for_run(MintForRun(connection_id=connection))
    # The control: the planted value is what came back, so its absence below is not vacuous.
    assert minted.value.get_secret_value() == PLANTED
    assert caplog.records, "the call logged nothing at all, so the scan below proves nothing"
    for record in caplog.records:
        assert PLANTED not in record.getMessage(), record.name
        assert PLANTED not in str(record.args), record.name
    async with runner.h.rooted() as conn:
        for table in (IDEMPOTENCY_TABLE, INSTALLATION_TABLE):
            name = f"{IDEMPOTENCY_SCHEMA}.{table}"
            # Asserted, not skipped: a scan of a table that is not there would pass for nothing.
            assert (await conn.execute(text("SELECT to_regclass(:t)"), {"t": name})).scalar()
            dump = (
                await conn.execute(
                    text(f"SELECT coalesce(string_agg(t::text, ''), '') FROM {name} t")
                )
            ).scalar()
            assert PLANTED not in (dump or ""), table
