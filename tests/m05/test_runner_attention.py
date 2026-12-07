# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The broker's two connection writes beyond the kernel suite (oaf-api#554, M05 amendment of
2026-11-20, oaf-runner#5).

``M05RunnerConnectionAttentionSuite`` (``tests/contract/test_m05_runner_real.py``) holds the
contract's eight names over the real listener. These hold what that suite does not look at:

* **Isolation, at the row.** A run whose recorded scope names another tenant's connection is
  ``connection.not_found`` from both operations, and nothing of the other tenant's changes: not its
  status, not ``last_refresh_run``, no refresh job queued, no event, no audit entry.
* **The service's own credential check**, below the listener's declaration: the in-process
  ``request_token_refresh`` and ``report_run_needs_attention`` refuse every kind but ``run``.
* **The ask is recorded before the provider is asked**, so a provider that cannot be reached still
  spends the run's one ask; it is not a refusal, so nothing is marked.
* **An OAuth connection with no consent** (no app, A19 refuses it) answers ``failed`` and reaches
  no provider.
* **``auth`` on every catalogue row**: ``kind.route_auth`` is the kernel's ``route_auth_for``.
"""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.contracts.m05_tools import (
    ConnectionKind,
    ReportNeedsAttention,
    RequestTokenRefresh,
    ToolsInternalV1,
    route_auth_for,
)
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid

from oaf_api.m05_tools.kinds import KINDS
from oaf_api.m05_tools.types import CreateConnectionRequest
from tests.dbsupport import Install
from tests.m05.runner_harness import RealRunnerAttentionHarness

pytestmark = pytest.mark.asyncio

_NEEDS_ATTENTION = "tools.connection.needs_attention"


@pytest.fixture
async def harness(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[RealRunnerAttentionHarness]:
    h = RealRunnerAttentionHarness(install, fresh_db, tmp_path / "master-keys", tmp_path / "files")
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def _code(call: object) -> str | None:
    try:
        await call  # type: ignore[misc]
    except ApiError as refused:
        return refused.code
    return None


def _row(harness: RealRunnerAttentionHarness, connection_id: str) -> tuple[object, ...]:
    found = harness.su.execute(
        "SELECT status, last_refresh_run, oauth_token_version, updated_at "
        "FROM m05_tools.connections WHERE id = %s",
        (to_uuid(connection_id, "conn"),),
    ).fetchone()
    assert found is not None
    return tuple(found)


def _jobs(harness: RealRunnerAttentionHarness, connection_id: str) -> int:
    found = harness.su.execute(
        "SELECT count(*) FROM oaf.jobs WHERE kind = 'oauth_refresh' AND connection_id = %s",
        (to_uuid(connection_id, "conn"),),
    ).fetchone()
    assert found is not None
    return int(found[0])


def _audit(harness: RealRunnerAttentionHarness, connection_id: str) -> int:
    found = harness.su.execute(
        "SELECT count(*) FROM m13_observability.audit_entries WHERE target_id = %s",
        (connection_id,),
    ).fetchone()
    assert found is not None
    return int(found[0])


async def test_a_run_naming_another_tenants_connection_changes_nothing_of_theirs(
    harness: RealRunnerAttentionHarness,
) -> None:
    mine = await harness.create_consented_oauth_connection(
        await harness.context("t1", "session", "builder")
    )
    theirs = await harness.create_consented_oauth_connection(
        await harness.context("t2", "session", "builder")
    )
    before, audited = _row(harness, theirs), _audit(harness, theirs)
    # The scope names the other tenant's id: M1 admits the use, the tenant wall hides the row.
    run = await harness.run_context("t1", [mine, theirs])
    client: ToolsInternalV1 = harness.internal()
    with bind_credential(run):
        refresh = client.request_token_refresh(RequestTokenRefresh(connection_id=theirs))
        assert await _code(refresh) == "connection.not_found"
        report = client.report_connection_needs_attention(
            ReportNeedsAttention(connection_id=theirs, reason_code="revoked")
        )
        assert await _code(report) == "connection.not_found"
    assert _row(harness, theirs) == before
    assert _jobs(harness, theirs) == 0
    assert await harness.provider_refreshes(theirs) == 0
    assert await harness.events("t2", _NEEDS_ATTENTION) == []
    assert _audit(harness, theirs) == audited
    # The control: the same run's own connection is refreshed, and its ask recorded.
    with bind_credential(run):
        answer = await harness.internal().request_token_refresh(
            RequestTokenRefresh(connection_id=mine)
        )
    assert answer.outcome == "refreshed"
    assert _row(harness, mine)[1] == to_uuid(run.actor.id, "run")


async def test_the_service_admits_only_a_run_credential(
    harness: RealRunnerAttentionHarness,
) -> None:
    """Below the listener's declaration: the in-process forms refuse every other kind before any
    read, so a second caller wired in process cannot widen them."""
    owner = await harness.context("t1", "session", "builder")
    connection_id = await harness.create_consented_oauth_connection(owner)
    before = _row(harness, connection_id)
    for kind in ("session", "api_key", "job"):
        ctx = await harness.context("t1", kind, "admin" if kind != "job" else None)
        refresh = harness.connections.request_token_refresh(ctx, connection_id)
        assert await _code(refresh) == "auth.credential_kind_not_accepted", kind
        report = harness.connections.report_run_needs_attention(ctx, connection_id)
        assert await _code(report) == "auth.credential_kind_not_accepted", kind
    assert _row(harness, connection_id) == before
    assert await harness.provider_refreshes(connection_id) == 0
    run = await harness.run_context("t1", [connection_id])
    assert (await harness.connections.request_token_refresh(run, connection_id)).outcome == (
        "refreshed"
    )


async def test_an_unreachable_provider_spends_the_runs_ask_and_marks_nothing(
    harness: RealRunnerAttentionHarness,
) -> None:
    owner = await harness.context("t1", "session", "builder")
    connection_id = await harness.create_consented_oauth_connection(owner)
    run = await harness.run_context("t1", [connection_id])
    harness.tokens.raises = ApiError("egress.unreachable", status=502)
    answer = await harness.connections.request_token_refresh(run, connection_id)
    assert (answer.outcome, answer.reason_key) == ("failed", "refresh_failed")
    assert await harness.provider_refreshes(connection_id) == 1
    assert await harness.status(connection_id) != "needs_attention"
    assert await harness.events("t1", _NEEDS_ATTENTION) == []
    # Recorded before the provider was asked: the same run asks again and nothing is sent.
    harness.tokens.raises = None
    again = await harness.connections.request_token_refresh(run, connection_id)
    assert again.outcome == "already_asked"
    assert await harness.provider_refreshes(connection_id) == 1


async def test_an_oauth_connection_with_no_consent_reaches_no_provider(
    harness: RealRunnerAttentionHarness,
) -> None:
    owner = await harness.context("t1", "session", "builder")
    created = await harness.connections.create(
        owner, CreateConnectionRequest(name="Mail unconsented", kind="gmail")
    )
    run = await harness.run_context("t1", [created.id])
    answer = await harness.connections.request_token_refresh(run, created.id)
    assert (answer.outcome, answer.reason_key) == ("failed", "refresh_failed")
    assert await harness.provider_refreshes(created.id) == 0
    assert _jobs(harness, created.id) == 0


def test_every_catalogue_row_names_its_route_auth_as_the_kernel_does() -> None:
    seen = set()
    for kind in KINDS.values():
        kernel = ConnectionKind.model_construct(
            kind=kind.kind, auth_method=kind.auth_method, delivery=kind.delivery
        )
        assert kind.route_auth == route_auth_for(kernel), kind.kind
        seen.add(kind.route_auth)
    assert seen == {"oauth", "api_key"}  # both values occur, so neither is a constant
    assert {k for k, v in KINDS.items() if v.route_auth == "oauth"} == {
        "gmail",
        "google_calendar",
        "github_oauth",
    }
