# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``M13ObservabilitySuite`` against the real M13 (``tests/m13/harness.py``), Task 15.

Every phase 1 name runs and none is skipped: the ``REAL_ONLY`` names are skipped only against a
fake, and this harness is ``in_process`` over a real database. There is no ``BUILT`` list, because
this task builds the whole phase 1 surface the suite names.

M3's sealing and installation-secret read are the kernel's ``FakeVault`` until Task 18, M4's usage
is the kernel's ``FakeProviders`` until Task 24, and M1's operator check is the database's own
``oaf.current_credential_is_operator()`` — the identity half of what ``PostgresOperatorCheck``
reads, so nothing here passes against a weaker rule on that half. The recency half (A129) is
deliberately not stood in for: this suite seeds no second factor, and a stand-in that answered it
would be this file deciding M1's window.

The suite runs twice. ``TestM13ObservabilityReal`` hands M13 to M1 in process.
``TestM13ObservabilityOverListener`` sends sign-up and self-service reset mail the way ``oaf-auth``
does, through ``ObservabilityInternalV1`` on the internal listener as service ``auth``
(oaf-api#162), with the same names and the same outbox assertions. Its one extra test proves the
mail really crossed the listener, which the outbox -- filled on the callee's side -- cannot show.
"""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime

import pytest
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m09_orchestrator import QueueHealth
from oaf_kernel.contracts.m10_runner import RunnerCapacity
from oaf_kernel.errors import ApiError
from oaf_kernel.testing.m13_observability import M13ObservabilitySuite

from tests.dbsupport import Install
from tests.m13.harness import ListenerObservabilityHarness, RealObservabilityHarness

_UNTENANTED = "POST /internal/m13/v1/send_untenanted_email"


class TestM13ObservabilityReal(M13ObservabilitySuite):
    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str
    ) -> AsyncIterator[RealObservabilityHarness]:
        h = RealObservabilityHarness(install, fresh_db)
        await h.start()
        try:
            yield h
        finally:
            await h.close()


class TestM13ObservabilityOverListener(M13ObservabilitySuite):
    @pytest.fixture
    async def harness(
        self, install: Install, fresh_db: str
    ) -> AsyncIterator[ListenerObservabilityHarness]:
        h = ListenerObservabilityHarness(install, fresh_db)
        await h.start()
        try:
            yield h
        finally:
            await h.close()

    async def test_self_service_mail_crosses_the_listener(
        self, harness: ListenerObservabilityHarness
    ) -> None:
        """Every untenanted message in the outbox arrived as a request on the listener.

        The outbox is recorded where M13 queues, so a harness that handed M1 the in-process M13
        would fill it identically; ``reached`` is what tells the two apart. One request per message,
        not "at least one": a retry that queued twice would show up here as a mismatch.
        """
        await harness.configure_email(True)
        await harness.sign_up("cris@example.test")
        await harness.request_password_reset("cris@example.test")

        queued = [m.template for m in harness.outbox() if m.sender == "send_untenanted_email"]
        assert queued == ["verify_email", "password_reset"]
        assert harness.reached.count(_UNTENANTED) == len(queued)


# --- phase 2 platform health (oaf-api#36) ---------------------------------------------------------
#
# Not suite names: the issue's own tests, against the real M13 and the real M18 definer under the
# API's login. M10 and M9 are other repositories; their answers are the kernel's count-only models,
# set on the harness, because what is measured here is what M13 makes of them.

_STALLED = (
    "INSERT INTO m18_files.tenant_tombstones (tenant_id, deleted_at, first_claimed_at, attempts, "
    "last_error) VALUES (%s, now() - interval '5 days', now() - interval '4 days', 7, 'failed')"
)
_FRESH = "INSERT INTO m18_files.tenant_tombstones (tenant_id) VALUES (%s)"


@pytest.fixture
async def real(install: Install, fresh_db: str) -> AsyncIterator[RealObservabilityHarness]:
    h = RealObservabilityHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def test_health_lists_runner_capacity_queue_depth_failing_boxes_and_overdue_purges(
    real: RealObservabilityHarness,
) -> None:
    op = await real.operator_context()

    # Nobody reported: the runner and the orchestrator could not be asked. None, never zero.
    quiet = await real.health.platform_health(op)
    assert (quiet.runners, quiet.queue_depth, quiet.failing_boxes) == ({}, None, None)
    assert quiet.queue_oldest_wait_s is None
    assert quiet.purges_overdue == 0  # M18 answered: no tombstone at all
    assert "health.tenant_purge_stalled" not in quiet.warnings
    assert "health.egress_installation_wide" not in quiet.warnings

    real.sources.capacity = RunnerCapacity(
        boxes_running=3, capacity=8, failing_boxes=2, installation_wide_egress_entries=1
    )
    real.sources.queue = QueueHealth(depth=5, oldest_wait_s=42.0)
    real.su.execute(_STALLED, (uuid.uuid4(),))
    real.su.execute(_STALLED, (uuid.uuid4(),))
    real.su.execute(_FRESH, (uuid.uuid4(),))  # deleted just now: not overdue

    report = await real.health.platform_health(op)
    assert report.runners == {"capacity": 8, "busy": 3}
    assert (report.queue_depth, report.failing_boxes, report.purges_overdue) == (5, 2, 2)
    assert report.queue_oldest_wait_s == 42.0
    assert "health.tenant_purge_stalled" in report.warnings
    assert "health.egress_installation_wide" in report.warnings

    # The note is standing only while an installation-wide entry exists.
    real.sources.capacity = RunnerCapacity(
        boxes_running=0, capacity=8, failing_boxes=0, installation_wide_egress_entries=0
    )
    # An empty queue has no oldest wait: M9's null is carried, never turned into zero.
    real.sources.queue = QueueHealth(depth=0, oldest_wait_s=None)
    calm = await real.health.platform_health(op)
    assert (calm.queue_depth, calm.queue_oldest_wait_s) == (0, None)
    assert "health.egress_installation_wide" not in calm.warnings
    assert calm.failing_boxes == 0 and calm.runners == {"capacity": 8, "busy": 0}


async def test_platform_health_with_two_tenants_present_names_neither(
    real: RealObservabilityHarness,
) -> None:
    """Both tenants have overdue purges and audit rows carrying their names; the report counts
    the purges and carries no tenant id, name or tombstone of either. A tenant owner is refused."""
    a = await real.context("a", "session", "owner")
    b = await real.context("b", "session", "owner")
    for ctx, name in ((a, "Acme PLANT-A"), (b, "Beta PLANT-B")):
        await real.audit.record_audit(ctx, _entry(ctx, name))
    gone = [uuid.uuid4(), uuid.uuid4()]
    for tenant in gone:
        real.su.execute(_STALLED, (tenant,))
    real.sources.capacity = RunnerCapacity(
        boxes_running=2, capacity=4, failing_boxes=1, installation_wide_egress_entries=0
    )
    real.sources.queue = QueueHealth(depth=2, oldest_wait_s=1.5)

    report = await real.health.platform_health(await real.operator_context())
    dumped = report.model_dump_json()
    assert report.purges_overdue == 2
    for leaked in ("PLANT", a.tenant_id, b.tenant_id, *map(str, gone), *(t.hex for t in gone)):
        assert leaked not in dumped, leaked
    for owner in (a, b):
        with pytest.raises(ApiError) as refused:
            await real.health.platform_health(owner)
        assert refused.value.code == "auth.operator_required"


def _entry(ctx: TenantContext, name: str) -> AuditEntry:
    return AuditEntry(
        tenant_id=ctx.tenant_id,
        actor=ctx.actor,
        source=ctx.source,
        action="workspace.renamed",
        target_kind="tenant",
        target_id=ctx.tenant_id,
        before=None,
        after={"name": name},
        at=datetime.now(UTC),
        request_id=ctx.request_id,
    )
