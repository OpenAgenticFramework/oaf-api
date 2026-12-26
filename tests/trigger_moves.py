# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M11 and M9 around a publish that dies before its trigger move (oaf-api#16), for
``tests/m06`` and ``tests/m08``: both are other services, so what they decide is stood in here over
the trigger row ``tests/m01/harness.py`` plants, which M11's stand-in definer reads."""

import uuid
from collections.abc import Awaitable, Callable
from typing import Any

from oaf_kernel.context import TenantContext
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid


class ProcessDied(BaseException):
    """The API process gone at this line: no ``except Exception`` of its own runs after it."""


class PinningTriggers:
    """M11's ``set_triggers_enabled_for``: refuses a version that is not the live one, else moves
    every trigger of the target to it. ``down`` is an M11 that does not answer; ``refuse`` answers
    that code; ``broken`` is the one target it fails on."""

    def __init__(self, su: Any, table: str, prefix: str) -> None:
        self.su = su
        self.table = table
        self.prefix = prefix
        self.down = False
        self.refuse: str | None = None
        self.broken: str | None = None
        self.meanwhile: Callable[[], Awaitable[Any]] | None = None
        self.calls: list[tuple[str, int, bool, str]] = []

    async def set_triggers_enabled_for(
        self, ctx: TenantContext, target: Any, enabled: bool, *, operation_id: str | None = None
    ) -> int:
        self.calls.append((target.id, target.version, enabled, ctx.actor.id))
        if self.down:
            raise ConnectionError("M11 is away")
        if target.id == self.broken:
            raise ApiError("platform.internal", status=500)
        if self.refuse is not None:
            raise ApiError(self.refuse, status=409)
        live = self.su.execute(
            f"SELECT current_version FROM {self.table} WHERE id = %s",
            (to_uuid(target.id, self.prefix),),
        ).fetchone()
        if enabled and live != (target.version,):
            raise ApiError("trigger.target_not_published", status=409)
        if enabled:
            self.su.execute(
                "UPDATE t11_sources.triggers SET target_version = %s WHERE target_id = %s",
                (target.version, target.id),
            )
        meanwhile, self.meanwhile = self.meanwhile, None
        if meanwhile is not None:
            await meanwhile()
        return 1


class Firings:
    """One trigger of ``target_id``, and M9's decision on each of its firings."""

    def __init__(self, m01: Any, su: Any, kind: str, target_id: str) -> None:
        self.m01, self.su, self.kind, self.target_id = m01, su, kind, target_id
        self.trigger = new_id("trg")

    def pin(self) -> int:
        row = self.su.execute(
            "SELECT target_version FROM t11_sources.triggers WHERE id = %s",
            (uuid.UUID(hex=self.trigger.split("_")[1]),),
        ).fetchone()
        assert row is not None
        return int(row[0])

    async def job(self, version: int) -> TenantContext:
        """The bound credential of a firing; ``version`` is what a new trigger is made at."""
        found: TenantContext = await self.m01.pinned_firing_job(
            "t1", (self.kind, self.target_id, version), trigger=self.trigger
        )
        return found

    async def fire(
        self,
        current: Callable[[TenantContext, str], Awaitable[Any]],
        frozen: Callable[[TenantContext, int], Awaitable[Any]],
    ) -> int:
        """The version this firing starts: the pin, refused unless it is the live one, its frozen
        content read under the firing's own credential (M9 ``_queue_triggered_target``)."""
        pin = self.pin()
        job = await self.job(pin)
        if (await current(job, self.target_id)).version != pin:
            raise ApiError("run.definition_not_published", status=409)
        await frozen(job, pin)
        return pin


def pending(su: Any, table: str, row_id: uuid.UUID) -> bool:
    row = su.execute(
        f"SELECT trigger_move_pending_since IS NOT NULL FROM {table} WHERE id = %s", (row_id,)
    ).fetchone()
    assert row is not None
    return bool(row[0])


def age(su: Any, table: str) -> None:
    """Every marker as a minute has made it: older than a publish in flight."""
    su.execute(
        f"UPDATE {table} SET trigger_move_pending_since = trigger_move_pending_since "
        "- interval '60 seconds' WHERE trigger_move_pending_since IS NOT NULL"
    )
