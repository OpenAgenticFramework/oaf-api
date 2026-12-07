# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The owner's tenant export: what it holds and where it comes from (oaf-api#31, Phase 2 Task 1d).

Contract M02 section 2 (``TenantExports``) and design 6.2: an owner exports the workspace, and
the archive is stored through M18 (``store_file`` with owner kind ``tenant_export``) and handed
back as an M18 download link once the export is ``done``. The archive is ``jsonl``, one JSON
object per line, each with a ``type``:

* ``export`` -- the first line: the export's own id, the format version, and when it was made;
* ``settings`` -- the workspace's own row: name, kind, default language, whether it is a publisher
  or a buyer, and when it was created. Read behind the tenant wall, so it is the caller's row;
* ``member`` -- one per member, from ``M01.list_members_with_role`` with every role: user id, name,
  email, language and role. No credential, no hash: M1's directory returns none;
* ``run`` -- one per run, from ``M09.export_runs_for_tenant``, the run as M9 returns it.
* ``workflow`` -- one per workflow that is not deleted, from ``M08.export_for_tenant``: its
  ``WorkflowDefinitionDoc`` (draft and every published version; connection ids only) (oaf-api#61).
* ``agent`` -- one per agent that is not deleted, from ``M06.export_for_tenant``: its
  ``AgentDefinitionDoc`` (name, live version and every published version as frozen; connection ids
  only) (oaf-api#55).

**Only the caller's own data, by construction.** Every source is asked with the owner's own
``TenantContext`` and nothing else: the wall answers the settings row, M1's ``member_profiles``
answers the members, and M9 scopes its export to the caller's credential (it is ``session (owner)``
over the internal listener). No query here names a tenant id.

**No secret value.** None of the three sources returns one: the tenant row holds none (M2 holds no
secret, section 1), M1's directory carries contact fields only, and a run's record is its view. A
summary-only run (P2-G15) exports its summary and **never its input or output**: M9 already answers
them as ``None``, and this module drops them again whatever M9 sent, so a fault on the far side of
the internal call cannot put kept-out data into an archive that outlives the run.

Workflows joined in oaf-api#61 and agents in oaf-api#55. A workflow and a frozen agent name
connections by id, and neither M8 nor M6 holds a secret column, so a ``workflow`` or an ``agent``
line carries no secret value either.
"""

import json
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol, get_args

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import MemberContact, Role
from oaf_kernel.contracts.m06_agents import AgentDefinitionDoc
from oaf_kernel.contracts.m08_workflows import WorkflowDefinitionDoc
from oaf_kernel.contracts.m09_orchestrator import (
    ExportRunsForTenantRequest,
    Run,
    RunExportRecord,
)
from oaf_kernel.contracts.m18_files import FileMeta, Link, OwnerRef
from oaf_kernel.db.scope import bind_credential
from oaf_kernel.errors import ApiError

#: The archive's format version, written on its first line. A reader keys on it, so a change to
#: the shape of any line is a new version.
FORMAT = 1
CONTENT_TYPE = "application/x-ndjson"
#: The largest archive an export builds, in bytes. The archive is built in memory before it is
#: handed to M18, so this cap is what bounds it. Building stops as soon as the archive passes it,
#: so the process holds at most the cap plus one line, and the export ends ``failed`` with
#: ``error_key = "file.too_large"``. M18's ``store_file`` streams since oaf-api#683, so the cap
#: can be raised, or replaced, once the archive is streamed into it rather than built whole.
MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
ALL_ROLES: tuple[Role, ...] = get_args(Role)


class ExportRuns(Protocol):
    """``M09.export_runs_for_tenant`` as this module consumes it (contract M09 section 2)."""

    def export_runs_for_tenant(self, ctx: TenantContext) -> AsyncIterator[RunExportRecord]: ...


class ExportWorkflows(Protocol):
    """``M08.export_for_tenant`` as this module consumes it (contract M08 section 2)."""

    def export_for_tenant(self, ctx: TenantContext) -> AsyncIterator[WorkflowDefinitionDoc]: ...


class ExportAgents(Protocol):
    """``M06.export_for_tenant`` as this module consumes it (contract M06 section 2)."""

    def export_for_tenant(self, ctx: TenantContext) -> AsyncIterator[AgentDefinitionDoc]: ...


class ExportFiles(Protocol):
    """The three M18 operations the export uses (contract M18 section 2)."""

    async def store_file(
        self,
        ctx: TenantContext,
        owner: OwnerRef,
        name: str,
        content_type: str,
        data: AsyncIterator[bytes],
    ) -> FileMeta: ...

    async def issue_download_link(self, ctx: TenantContext, file_id: str) -> Link: ...

    async def delete_file(self, ctx: TenantContext, file_id: str) -> None: ...


class ExportDirectory(Protocol):
    """``M01.list_members_with_role`` (contract M01 section 2, ``Directory``)."""

    async def list_members_with_role(
        self, ctx: TenantContext, roles: Sequence[Role]
    ) -> list[MemberContact]: ...


@dataclass(frozen=True)
class ExportSources:
    """What an export reads and where it puts the archive. Attached after the service is built
    (``PostgresTenancy.use_exports``), as M18 is built over the authorizer that reads M2."""

    runs: ExportRuns
    files: ExportFiles
    directory: ExportDirectory
    #: ``None`` only where a process serves no M8 (some tests); the API always binds it.
    workflows: ExportWorkflows | None = None
    #: ``None`` only where a process serves no M6 (some tests); the API always binds it.
    agents: ExportAgents | None = None


class OrchestratorExportRuns:
    """``M09.export_runs_for_tenant`` over oaf-orchestrator's internal listener, page by page,
    under the owner's own credential (``kinds={"session"}``; M9 authorizes the owner role)."""

    def __init__(self, client: Any) -> None:
        self._client = client

    async def export_runs_for_tenant(self, ctx: TenantContext) -> AsyncIterator[RunExportRecord]:
        cursor: str | None = None
        while True:
            with bind_credential(ctx):
                batch = await self._client.export_runs_for_tenant(
                    ExportRunsForTenantRequest(cursor=cursor)
                )
            for record in batch.records:
                yield record
            if batch.next_cursor is None:
                return
            cursor = batch.next_cursor


def _line(value: dict[str, Any]) -> bytes:
    return (json.dumps(value, separators=(",", ":"), default=str) + "\n").encode()


def run_line(run: Run) -> dict[str, Any]:
    """One run's line. A summary-only run, or one whose data was not kept, carries no input and
    no output, whatever M9 sent (module docstring)."""
    kept = run.data_kept and not run.summary_only
    view = run.model_dump(mode="json")
    if not kept:
        view["input"] = None
        view["output"] = None
        view["data_kept"] = False
    return {"type": "run", "run": view}


async def build_archive(
    ctx: TenantContext,
    sources: ExportSources,
    *,
    export_id: str,
    made_at: datetime,
    settings: dict[str, Any],
    max_bytes: int = MAX_ARCHIVE_BYTES,
    beat: Callable[[], Awaitable[None]] | None = None,
) -> bytes:
    """The whole archive, in memory and never past ``max_bytes`` (``MAX_ARCHIVE_BYTES``): over it
    is ``file.too_large``, raised before the next line is read. ``beat`` is awaited after every
    run read from M9, so the export's heartbeat moves while it pages (the caller throttles it)."""
    out = bytearray()

    def add(value: dict[str, Any]) -> None:
        out.extend(_line(value))
        if len(out) > max_bytes:
            raise ApiError("file.too_large", status=413)

    add({"type": "export", "id": export_id, "format": FORMAT, "made_at": made_at})
    add({"type": "settings", **settings})
    for member in await sources.directory.list_members_with_role(ctx, ALL_ROLES):
        add({"type": "member", **member.model_dump(mode="json")})
    async for record in sources.runs.export_runs_for_tenant(ctx):
        add(run_line(record.run))
        if beat is not None:
            await beat()
    if sources.workflows is not None:
        async for doc in sources.workflows.export_for_tenant(ctx):
            add({"type": "workflow", "workflow": doc.model_dump(mode="json")})
            if beat is not None:
                await beat()
    if sources.agents is not None:
        async for agent in sources.agents.export_for_tenant(ctx):
            add({"type": "agent", "agent": agent.model_dump(mode="json")})
            if beat is not None:
                await beat()
    return bytes(out)
