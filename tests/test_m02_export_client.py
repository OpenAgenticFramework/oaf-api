# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``OrchestratorExportRuns``: M2's client for ``M09.export_runs_for_tenant`` (oaf-api#31).

What M2 owns on this path is asking under the owner's own credential and reading every page
once. Which runs a credential reaches is M9's scoping, behind oaf-orchestrator's wall, and is
tested in that repository (oaf-orchestrator#46: its done-when plants runs in two tenants). The
listener itself cannot run in this repository's tests.
"""

from typing import Any

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m09_orchestrator import (
    ExportRunsForTenantRequest,
    RunExportBatch,
)
from oaf_kernel.db.scope import current_tenant_context
from pydantic import SecretStr

from oaf_api.m02_tenancy.export import OrchestratorExportRuns
from tests.contract.test_m02_real import _run


def _owner(tenant: str) -> TenantContext:
    return TenantContext(
        tenant_id=tenant,
        actor=Actor(kind="user", id="usr_0190f5a0000070008000000000000001"),
        credential="session",
        credential_hash=SecretStr("a" * 64),
        source="ui",
        request_id="req_0190f5a0000070008000000000000001",
    )


class _Listener:
    """oaf-orchestrator's listener as the client sees it: three pages, and who asked."""

    def __init__(self) -> None:
        self.calls: list[tuple[str | None, Any]] = []
        self.pages = {
            None: (["run_1", "run_2"], "c1"),
            "c1": (["run_3"], "c2"),
            "c2": ([], None),
        }

    async def export_runs_for_tenant(self, request: ExportRunsForTenantRequest) -> RunExportBatch:
        self.calls.append((request.cursor, current_tenant_context.get(None)))
        ids, nxt = self.pages[request.cursor]
        records = [{"run": _run(i, summary_only=False, data=None)} for i in ids]
        return RunExportBatch.model_validate({"records": records, "next_cursor": nxt})


async def test_every_page_read_once_under_the_owners_own_credential() -> None:
    listener = _Listener()
    owner = _owner("ten_0190f5a0000070008000000000000001")
    got = [r.run.id async for r in OrchestratorExportRuns(listener).export_runs_for_tenant(owner)]
    assert got == ["run_1", "run_2", "run_3"]
    assert [cursor for cursor, _ in listener.calls] == [None, "c1", "c2"]
    # Each page is asked with the owner's context bound, and nothing is left bound after it.
    assert [ctx for _, ctx in listener.calls] == [owner, owner, owner]
    assert current_tenant_context.get(None) is None
