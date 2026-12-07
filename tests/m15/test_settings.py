# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The workspace's act-without-asking setting and its audit (OpenAgenticFramework#572): the change
and its audit entry commit or fail together."""

from typing import Any

import pytest
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m15_assistant import AssistantSettingsIn
from oaf_kernel.errors import ApiError

from tests.dbsupport import Install
from tests.m15.harness import RealAssistantHarness

pytestmark = pytest.mark.anyio


class _FailingAudit:
    """The real audit log, except that the next settings entry fails."""

    def __init__(self) -> None:
        self.real: Any = None
        self.fail_next = False
        self.fail_lapse = False
        #: Seconds each end entry waits before it is written, holding its transaction open, so a
        #: second reader starts while the first has not committed.
        self.slow_lapse = 0.0

    async def record_audit(self, ctx: TenantContext, entry: AuditEntry) -> None:
        if self.fail_next and entry.action == "assistant.settings.updated":
            self.fail_next = False
            raise ApiError("platform.unavailable", status=503)
        if self.fail_lapse and entry.action == "assistant.settings.lapsed":
            self.fail_lapse = False
            raise ApiError("platform.unavailable", status=503)
        if self.slow_lapse and entry.action == "assistant.settings.lapsed":
            import asyncio

            await asyncio.sleep(self.slow_lapse)
        await self.real.record_audit(ctx, entry)

    async def query_audit(self, *args: Any, **kwargs: Any) -> Any:
        return await self.real.query_audit(*args, **kwargs)


@pytest.fixture
async def failing(install: Install, fresh_db: str) -> Any:
    h = RealAssistantHarness(install, fresh_db)
    audit = _FailingAudit()
    h.audit_reads = audit
    await h.start()
    audit.real = h.audit
    try:
        yield h, audit
    finally:
        await h.close()


async def test_a_failed_audit_leaves_the_setting_unchanged(failing: Any) -> None:
    h, audit = failing
    admin = await h.person("usr_ada", "t1", "admin")
    audit.fail_next = True
    with pytest.raises(ApiError):
        await h.assistant.update_settings(admin, AssistantSettingsIn(act_without_asking=True))
    assert (await h.assistant.get_settings(admin)).act_without_asking is False
    stored = h.su.execute(
        "SELECT count(*) FROM m15_assistant.workspace_settings WHERE act_without_asking"
    ).fetchone()
    assert stored == (0,), "the setting changed without its audit entry"
    # The retry is not a no-op: it changes the setting and records it.
    on = await h.assistant.update_settings(admin, AssistantSettingsIn(act_without_asking=True))
    assert on.act_without_asking is True
    entries = h.su.execute(
        "SELECT count(*) FROM m13_observability.audit_entries "
        "WHERE action = 'assistant.settings.updated'"
    ).fetchone()
    assert entries == (1,)


async def test_two_admins_turning_it_on_at_once_record_one_change(
    harness: RealAssistantHarness,
) -> None:
    import asyncio

    ada = await harness.person("usr_ada", "t1", "admin")
    oto = await harness.person("usr_oto", "t1", "admin")
    turn_on = AssistantSettingsIn(act_without_asking=True)
    first, second = await asyncio.gather(
        harness.assistant.update_settings(ada, turn_on),
        harness.assistant.update_settings(oto, turn_on),
    )
    assert first.act_without_asking and second.act_without_asking
    entries = harness.su.execute(
        "SELECT actor_id FROM m13_observability.audit_entries "
        "WHERE action = 'assistant.settings.updated'"
    ).fetchall()
    assert len(entries) == 1, entries
    stored = harness.su.execute(
        "SELECT changed_by FROM m15_assistant.workspace_settings"
    ).fetchall()
    assert stored == [(entries[0][0],)], "changed_by is not the admin whose change was recorded"


class _NoDirectory:
    async def describe_users(self, ctx: Any, user_ids: Any) -> Any:
        raise ApiError("platform.unavailable", status=503)


async def test_the_put_answers_the_effective_value(harness: RealAssistantHarness) -> None:
    """With the directory refusing, the changer cannot be confirmed as admin: PUT answers off, as
    GET does, not the stored value."""
    harness.real_assistant._roles = _NoDirectory()
    admin = await harness.person("usr_ada", "t1", "admin")
    put = await harness.assistant.update_settings(
        admin, AssistantSettingsIn(act_without_asking=True)
    )
    got = await harness.assistant.get_settings(admin)
    assert put.act_without_asking is False
    assert put == got


async def test_turning_off_a_never_changed_setting_records_nothing(
    harness: RealAssistantHarness,
) -> None:
    admin = await harness.person("usr_ada", "t1", "admin")
    off = await harness.assistant.update_settings(
        admin, AssistantSettingsIn(act_without_asking=False)
    )
    assert (off.act_without_asking, off.changed_by, off.changed_at) == (False, None, None)
    entries = harness.su.execute(
        "SELECT count(*) FROM m13_observability.audit_entries "
        "WHERE action = 'assistant.settings.updated'"
    ).fetchone()
    assert entries == (0,)


# ---- It switches itself off after 24 hours (amended 2026-12-02, OpenAgenticFramework#572) -------
# The kernel suite holds the rule; these are what only a real database shows: the lock that makes
# the end one entry when two members read at once, and the end's entry committing with its write.


def _lapses(h: RealAssistantHarness) -> list[Any]:
    return h.su.execute(
        "SELECT actor_id FROM m13_observability.audit_entries "
        "WHERE action = 'assistant.settings.lapsed'"
    ).fetchall()


async def test_two_members_reading_after_the_end_record_it_once(failing: Any) -> None:
    import asyncio
    from datetime import timedelta

    harness, audit = failing
    admin = await harness.person("usr_ada", "t1", "admin")
    ana = await harness.person("usr_ana", "t1", "viewer")
    await harness.assistant.update_settings(admin, AssistantSettingsIn(act_without_asking=True))
    await harness.advance(timedelta(hours=24))
    # The first reader's end entry holds its transaction open while the second reads: without
    # the row lock, both would find it stored on and both would record its end.
    audit.slow_lapse = 0.5
    first, second = await asyncio.gather(
        harness.assistant.get_settings(admin), harness.assistant.get_settings(ana)
    )
    assert first.act_without_asking is False and second.act_without_asking is False
    assert len(_lapses(harness)) == 1
    stored = harness.su.execute(
        "SELECT act_without_asking, revision FROM m15_assistant.workspace_settings"
    ).fetchall()
    # Created off at revision 1, turned on (2), stored off at its end (3): one write each.
    assert stored == [(False, 3)]


async def test_a_failed_end_entry_leaves_it_stored_and_the_next_read_records_it(
    failing: Any,
) -> None:
    from datetime import timedelta

    h, audit = failing
    admin = await h.person("usr_ada", "t1", "admin")
    await h.assistant.update_settings(admin, AssistantSettingsIn(act_without_asking=True))
    await h.advance(timedelta(hours=24, minutes=5))
    audit.fail_lapse = True
    with pytest.raises(ApiError):
        await h.assistant.get_settings(admin)
    stored = h.su.execute(
        "SELECT act_without_asking FROM m15_assistant.workspace_settings"
    ).fetchall()
    assert stored == [(True,)], "the end was stored without its audit entry"
    assert _lapses(h) == []
    assert (await h.assistant.get_settings(admin)).act_without_asking is False
    assert len(_lapses(h)) == 1


async def test_a_put_that_waits_on_the_lock_across_the_end_records_the_end(
    harness: RealAssistantHarness,
) -> None:
    """The time is read once the row lock is held, not before: a PUT queued behind another
    transaction while the 24 hours run out sees them over, records the end, and its own off is
    then a write of the value already stored."""
    import asyncio
    from datetime import timedelta

    from tests.dbsupport import admin

    ada = await harness.person("usr_ada", "t1", "admin")
    await harness.assistant.update_settings(ada, AssistantSettingsIn(act_without_asking=True))
    await harness.advance(timedelta(hours=24) - timedelta(seconds=1))

    holder = admin(harness.database)
    holder.autocommit = False
    try:
        holder.execute("SELECT 1 FROM m15_assistant.workspace_settings FOR UPDATE")
        put = asyncio.create_task(
            harness.assistant.update_settings(ada, AssistantSettingsIn(act_without_asking=False))
        )
        # The PUT is now waiting on the lock (it cannot have finished: the row is held).
        for _ in range(50):
            await asyncio.sleep(0.05)
            waiting = harness.su.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' "
                "AND query ILIKE '%workspace_settings%'"
            ).fetchone()
            if waiting and waiting[0] > 0:
                break
        assert not put.done()
        await harness.advance(timedelta(seconds=2))
    finally:
        holder.rollback()
        holder.close()
    off = await put
    assert off.act_without_asking is False
    actions = harness.su.execute(
        "SELECT action FROM m13_observability.audit_entries "
        "WHERE action LIKE 'assistant.settings.%' ORDER BY seq"
    ).fetchall()
    assert actions == [("assistant.settings.updated",), ("assistant.settings.lapsed",)]


async def test_a_definition_read_delayed_across_the_end_answers_it_absent(
    harness: RealAssistantHarness,
) -> None:
    """The definition M9 reads takes the time once it has read the setting, not before: a read
    that waits (here behind a table lock) while the 24 hours run out answers it absent."""
    import asyncio
    from datetime import timedelta

    from tests.dbsupport import admin

    await harness.install_assistant_package("1.0.0")
    ada = await harness.person("usr_ada", "t1", "admin")
    await harness.assistant.update_settings(ada, AssistantSettingsIn(act_without_asking=True))
    conv = await harness.assistant.start_conversation(ada, "build_agent", None)
    run = await harness.run_context_of(conv.id)
    await harness.advance(timedelta(hours=24) - timedelta(seconds=1))
    on = await harness.assistant.get_assistant_definition(run, conv.run_id)
    assert on.act_without_asking is not None

    holder = admin(harness.database)
    holder.autocommit = False
    try:
        holder.execute("LOCK TABLE m15_assistant.workspace_settings IN ACCESS EXCLUSIVE MODE")
        read = asyncio.create_task(harness.assistant.get_assistant_definition(run, conv.run_id))
        for _ in range(100):
            await asyncio.sleep(0.05)
            waiting = harness.su.execute(
                "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' "
                "AND query ILIKE '%workspace_settings%'"
            ).fetchone()
            if waiting and waiting[0] > 0:
                break
        assert waiting and waiting[0] > 0, "the definition read never waited on the table"
        assert not read.done()
        await harness.advance(timedelta(seconds=2))
    finally:
        holder.rollback()
        holder.close()
    assert (await read).act_without_asking is None
