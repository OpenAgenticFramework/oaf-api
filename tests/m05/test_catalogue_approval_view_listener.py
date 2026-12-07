# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``ToolsInternalV1.catalogue_approval_view`` over the real listener (oaf-kernel#296;
OpenAgenticFramework#598, M09 item 1).

M9 creates an assistant's catalogue import ``assistant_change`` in ``oaf-orchestrator`` and stores
M05's content hash and card (R26). Called here as service ``orchestrator`` under a real ``run``
credential, mounted by the production ``mount`` over the real catalogue.
"""

import json
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.contracts.m01_identity import TargetRef
from oaf_kernel.contracts.m05_tools import (
    CatalogueApprovalViewRequest,
    CatalogueImportIn,
    ToolsInternalV1,
    catalogue_import_hash,
)
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError
from oaf_kernel.testing.m05_tools import catalogue_entry

from tests.dbsupport import Install
from tests.m05.catalogue_harness import document_for
from tests.m05.runner_harness import RealRunnerBoxStartHarness

pytestmark = pytest.mark.asyncio

DEMO = "demo"


@pytest.fixture
async def harness(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[RealRunnerBoxStartHarness]:
    h = RealRunnerBoxStartHarness(install, fresh_db, tmp_path / "master-keys", tmp_path / "files")
    await h.start()
    entry = catalogue_entry()
    h.su.execute(
        "INSERT INTO m05_tools.api_catalogue (slug, title, description, keywords, server_host, "
        "upstream, document_digest, operations, connection_kinds, default_enabled) "
        "VALUES (%s, %s, %s, %s, %s, '{}'::jsonb, %s, %s::jsonb, %s, true)",
        (
            entry.slug,
            entry.title,
            entry.description,
            list(entry.keywords),
            entry.server_host,
            entry.document_digest,
            json.dumps([op.model_dump(mode="json") for op in entry.operations]),
            list(entry.connection_kinds),
        ),
    )
    h.catalogue_documents.documents[(entry.slug, entry.document_digest)] = document_for(entry)
    try:
        yield h
    finally:
        await h.close()


def _request(**changes: object) -> CatalogueApprovalViewRequest:
    fields: dict[str, object] = {
        "slug": DEMO,
        "revision": 1,
        "operations": ("repos/list-for-org",),
        "for_target_id": "agt_x",
        "operation_id": "createPendingAction",
        "confirmed_target": TargetRef(kind="api_catalogue_entry", id=DEMO),
    }
    fields.update(changes)
    return CatalogueApprovalViewRequest.model_validate(fields)


async def _code(call: object) -> str:
    try:
        await call  # type: ignore[misc]
    except ApiError as refused:
        return refused.code
    raise AssertionError("the call was not refused")


async def test_orchestrator_reads_the_import_card_under_the_creating_run(
    harness: RealRunnerBoxStartHarness,
) -> None:
    run = await harness.context("t1", "run")
    orchestrator: ToolsInternalV1 = harness.listener.client(ToolsInternalV1, "orchestrator")
    with bind_credential(run):
        view = await orchestrator.catalogue_approval_view(_request())
    assert view.content_hash == catalogue_import_hash(
        slug=DEMO,
        document_digest=catalogue_entry().document_digest,
        operations=("repos/list-for-org",),
        connection_id=None,
        for_target_id="agt_x",
    )
    assert "GET /orgs/{org}/repos" in view.diff and "public data only" in view.diff
    assert view.first_build_eligible is True
    body = CatalogueImportIn(operations=("repos/list-for-org",), for_target_id="agt_x")
    assert view == await harness.api_catalogue.approval_view(run, DEMO, 1, body)


async def test_another_operation_or_target_is_refused_and_a_stale_revision_is_never_rendered(
    harness: RealRunnerBoxStartHarness,
) -> None:
    run = await harness.context("t1", "run")
    orchestrator: ToolsInternalV1 = harness.listener.client(ToolsInternalV1, "orchestrator")
    with bind_credential(run):
        serving_another = _request(operation_id="importApiFromCatalogue")
        assert await _code(orchestrator.catalogue_approval_view(serving_another)) == (
            "auth.forbidden"
        )
        other = _request(confirmed_target=TargetRef(kind="api_catalogue_entry", id="other"))
        assert await _code(orchestrator.catalogue_approval_view(other)) == "auth.forbidden"
        agent = _request(confirmed_target=TargetRef(kind="agent", id=DEMO))
        assert await _code(orchestrator.catalogue_approval_view(agent)) == "auth.forbidden"
        stale = _request(revision=2)
        assert await _code(orchestrator.catalogue_approval_view(stale)) == (
            "pending_action.changed_since_approval"
        )
        missing = _request(
            slug="nope", confirmed_target=TargetRef(kind="api_catalogue_entry", id="nope")
        )
        assert await _code(orchestrator.catalogue_approval_view(missing)) == (
            "api_catalogue.not_found"
        )


async def test_only_the_orchestrator_under_a_run_credential(
    harness: RealRunnerBoxStartHarness,
) -> None:
    run = await harness.context("t1", "run")
    runner: ToolsInternalV1 = harness.listener.client(ToolsInternalV1, "runner")
    with bind_credential(run):
        assert await _code(runner.catalogue_approval_view(_request())) == "auth.forbidden"
    session = await harness.context("t1", "session", "builder")
    orchestrator: ToolsInternalV1 = harness.listener.client(ToolsInternalV1, "orchestrator")
    with bind_credential(session):
        assert await _code(orchestrator.catalogue_approval_view(_request())) == (
            "auth.credential_kind_not_accepted"
        )
