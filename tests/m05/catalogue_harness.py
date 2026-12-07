# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``RealCatalogueHarness``: the real API catalogue on a real database (OpenAgenticFramework#598,
part B), for the kernel's ``M05ApiCatalogueSuite`` and this repository's own catalogue tests.

What is real: ``PostgresApiCatalogue`` and ``OpenApiImports`` over ``m05_tools`` as ``oaf_app``
through the kernel's ``scoped_transaction``, M1's real ``authorize`` and run scopes (the
assistant's run is recorded and claimed as M9 records it), M13's real audit log and
``PostgresToolCatalogue``. What is scripted:

* **Shipping an entry.** ``ship_entry`` writes the entry's row into ``m05_tools.api_catalogue``
  as a migration would (as the superuser: no application login may write installation scope) and
  serves a document made from the entry's operations under the entry's digest. The suite's digests
  are planted values (``sha256:aaa…``), so the document source answers by (slug, digest) instead of
  hashing; the hashing source is ``ShippedDocuments``, tested on its own against the GitHub entry.
* **M9.** ``ScriptedApprovals`` holds each ``assistant_change`` as M9 would after
  ``approval_view``, and uses one up with M9's rules (``consume_approved_action``), or reads it back
  (``get_pending_action``) under the creating run only.
"""

import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION, RunScope
from oaf_kernel.contracts.m05_tools import (
    CATALOGUE_TARGET_KIND,
    IMPORT_OPERATION_ID,
    ApiCatalogueEntry,
    ApiCatalogueEntryDetail,
    ApiCatalogueSettingsIn,
    CatalogueImportIn,
    CatalogueImportView,
    ToolDescriptor,
)
from oaf_kernel.contracts.m09_orchestrator import ConfirmedCall, PendingAction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.pagination import Page, PageParams
from oaf_kernel.testing.harness import Role

from oaf_api.m05_tools.api_catalogue import CATALOGUE_OPERATIONS, PostgresApiCatalogue
from oaf_api.m05_tools.catalogue import BUILTIN_TOOLS, PostgresToolCatalogue, StaticToolCatalogue
from oaf_api.m05_tools.types import UpdateConnectionRequest
from tests.dbsupport import Install
from tests.m05.harness import RealConnectionsHarness

#: What the assistant's run may call here (its ``allowed_operations``, R20).
ASSISTANT_OPERATIONS = frozenset(
    {
        "listApiCatalogue",
        "getApiCatalogueEntry",
        "importApiFromCatalogue",
        "listTools",
        "getToolVersion",
    }
)


def document_for(entry: ApiCatalogueEntryDetail) -> bytes:
    """An OpenAPI 3.1 document with exactly the entry's operations, each answering JSON."""
    paths: dict[str, dict[str, Any]] = {}
    for op in entry.operations:
        names = [p.strip("{}") for p in op.path.split("/") if p.startswith("{")]
        paths.setdefault(op.path, {})[op.method.lower()] = {
            "operationId": op.key,
            "summary": op.summary,
            "parameters": [
                {"name": n, "in": "path", "required": True, "schema": {"type": "string"}}
                for n in names
            ],
            "responses": {
                "200": {
                    "description": "ok",
                    "content": {"application/json": {"schema": {"type": "object"}}},
                }
            },
        }
    return json.dumps(
        {
            "openapi": "3.1.0",
            "info": {"title": entry.title, "version": "1"},
            "servers": [{"url": f"https://{entry.server_host}"}],
            "paths": paths,
        },
        sort_keys=True,
    ).encode()


class PlantedDocuments:
    """``CatalogueDocuments`` answering what ``ship_entry`` planted, by (slug, digest)."""

    def __init__(self) -> None:
        self.documents: dict[tuple[str, str], bytes] = {}

    def document(self, slug: str, digest: str) -> bytes | None:
        return self.documents.get((slug, digest))


@dataclass
class _Action:
    run_actor: str
    call: ConfirmedCall
    content_hash: str
    approved: bool
    used_at: datetime | None = None


class ScriptedApprovals:
    """M9's ``consume_approved_action`` and ``get_pending_action`` over scripted actions."""

    def __init__(self) -> None:
        self.actions: dict[str, _Action] = {}
        self.consumed: list[str] = []

    async def consume_approved_action(
        self, ctx: TenantContext, action_id: str, call: ConfirmedCall, content_hash: str
    ) -> None:
        action = self.actions.get(action_id)
        if action is None or not action.approved or action.run_actor != ctx.actor.id:
            raise ApiError("pending_action.not_approved", status=403)
        if action.used_at is not None:
            raise ApiError("pending_action.already_used", status=409)
        if (action.call, action.content_hash) != (call, content_hash):
            raise ApiError("pending_action.changed_since_approval", status=409)
        action.used_at = datetime.now(UTC)
        self.consumed.append(action_id)

    async def get_pending_action(self, ctx: TenantContext, action_id: str) -> PendingAction:
        action = self.actions.get(action_id)
        if action is None or action.run_actor != ctx.actor.id:
            raise ApiError("pending_action.not_found", status=404)
        return PendingAction(
            id=action_id,
            kind="assistant_change",
            run_id=action.run_actor,
            step_id=None,
            created_by_kind="run",
            created_by_subject=None,
            created_by_run=action.run_actor,
            ledger_key=None,
            confirms=action.call,
            content_hash=action.content_hash,
            used_at=action.used_at,
            change_diff=None,
            subject="Add an API",
            description="",
            form_schema=None,
            deadline=None,
            deadline_outcome=None,
            status="approved" if action.approved else "rejected",
            answered_by=None,
            answered_by_kind="session",
            comment=None,
            form_values=None,
            answered_at=datetime.now(UTC),
        )


class LosingCatalogue(PostgresApiCatalogue):
    """The real service, which can lose one answer between the consume and the import."""

    lose_next = False
    between: Callable[[], None] | None = None

    async def _after_consume(self) -> None:
        if self.between is not None:
            between, self.between = self.between, None
            between()
        if self.lose_next:
            self.lose_next = False
            raise ApiError("platform.unavailable", status=503)


async def _serving[T](operation: str | None, call: Awaitable[T]) -> T:
    """``call`` with ``CURRENT_OPERATION`` bound, as M12's gateway binds it per route."""
    if operation is None:
        return await call
    token = CURRENT_OPERATION.set(operation)
    try:
        return await call
    finally:
        CURRENT_OPERATION.reset(token)


class ServedCatalogue:
    """The service as its routes reach it: each call under its own operationId."""

    def __init__(self, service: PostgresApiCatalogue) -> None:
        self.service = service

    async def list_entries(
        self, ctx: TenantContext, q: str | None, params: PageParams
    ) -> Page[ApiCatalogueEntry]:
        return await _serving("listApiCatalogue", self.service.list_entries(ctx, q, params))

    async def get_entry(self, ctx: TenantContext, slug: str) -> ApiCatalogueEntryDetail:
        return await _serving("getApiCatalogueEntry", self.service.get_entry(ctx, slug))

    async def import_entry(self, ctx: TenantContext, slug: str, body: CatalogueImportIn) -> str:
        return await _serving(IMPORT_OPERATION_ID, self.service.import_entry(ctx, slug, body))

    async def update_settings(
        self, ctx: TenantContext, slug: str, body: ApiCatalogueSettingsIn
    ) -> ApiCatalogueEntry:
        return await _serving(
            "updateApiCatalogueEntrySettings", self.service.update_settings(ctx, slug, body)
        )

    async def approval_view(
        self, ctx: TenantContext, slug: str, revision: int, body: CatalogueImportIn
    ) -> CatalogueImportView:
        # M9 calls it over the internal listener, not through a public route.
        return await self.service.approval_view(ctx, slug, revision, body)


class ServedTools:
    def __init__(self, tools: Callable[[], PostgresToolCatalogue]) -> None:
        self._tools = tools

    def __getattr__(self, name: str) -> Any:
        found = getattr(self._tools(), name)
        operation = {"find_tools": "listTools", "describe_tool": "getToolVersion"}.get(name)
        if operation is None:
            return found

        async def call(*args: Any, **kwargs: Any) -> Any:
            return await _serving(operation, found(*args, **kwargs))

        return call


class RealCatalogueHarness:
    kind = "in_process"

    def __init__(self, install: Install, database: str, key_dir: Path) -> None:
        self.base = RealConnectionsHarness(install, database, key_dir)
        self.extra: list[ToolDescriptor] = []
        self.documents = PlantedDocuments()
        self.approvals = ScriptedApprovals()

    async def start(self) -> None:
        await self.base.start()
        b = self.base
        b.m01.registry.declare_operations(CATALOGUE_OPERATIONS)
        self.service = LosingCatalogue(
            b.engine,
            b.audit,
            b.m01.authorizer,
            b.openapi,
            documents=self.documents,
            approvals=self.approvals,
        )
        self._tool_catalogue = PostgresToolCatalogue(b.engine)

    async def close(self) -> None:
        await self.base.close()

    # --- ContractHarness -------------------------------------------------------------------------

    async def context(
        self, tenant: str, kind: CredentialKind, role: Role | None = None
    ) -> TenantContext:
        return await self.base.context(tenant, kind, role)

    async def advance(self, delta: timedelta) -> None:
        await self.base.advance(delta)

    # --- M05CatalogueHarness ---------------------------------------------------------------------

    async def ship_entry(self, entry: ApiCatalogueEntryDetail) -> None:
        operations = [op.model_dump(mode="json") for op in entry.operations]
        self.base.su.execute(
            "INSERT INTO m05_tools.api_catalogue (slug, title, description, keywords, "
            "server_host, upstream, document_digest, operations, connection_kinds, "
            "default_enabled) VALUES (%s, %s, %s, %s, %s, '{}'::jsonb, %s, %s::jsonb, %s, true) "
            "ON CONFLICT (slug) DO UPDATE SET title = EXCLUDED.title, "
            "description = EXCLUDED.description, keywords = EXCLUDED.keywords, "
            "server_host = EXCLUDED.server_host, document_digest = EXCLUDED.document_digest, "
            "operations = EXCLUDED.operations, connection_kinds = EXCLUDED.connection_kinds",
            (
                entry.slug,
                entry.title,
                entry.description,
                list(entry.keywords),
                entry.server_host,
                entry.document_digest,
                json.dumps(operations),
                list(entry.connection_kinds),
            ),
        )
        self.documents.documents[(entry.slug, entry.document_digest)] = document_for(entry)

    def catalogue(self) -> ServedCatalogue:
        return ServedCatalogue(self.service)

    def tools(self) -> Any:
        return ServedTools(lambda: self._tool_catalogue)

    async def add_builtin(self, descriptor: ToolDescriptor) -> None:
        self.extra.append(descriptor)
        self._tool_catalogue = PostgresToolCatalogue(
            self.base.engine, StaticToolCatalogue([*BUILTIN_TOOLS, *self.extra])
        )

    async def create_github_connection(
        self, ctx: TenantContext, repository: str, token: str
    ) -> str:
        return await self.base.create_github_connection(ctx, repository, token)

    async def update_connection(
        self,
        ctx: TenantContext,
        connection_id: str,
        *,
        secret_hosts: list[str] | None = None,
        allows_imported_operations: bool | None = None,
    ) -> None:
        await self.base.connections.update(
            ctx,
            connection_id,
            UpdateConnectionRequest(
                secret_hosts=secret_hosts, allows_imported_operations=allows_imported_operations
            ),
        )

    async def assistant_run(self, tenant: str) -> TenantContext:
        user = await self.context(tenant, "session", "builder")
        run_id = new_id("run")
        scope = RunScope(
            version_ref="assistant:assistant:1",
            started_by=user.actor.id,
            bound_connection_ids=frozenset(),
            providers=frozenset(),
            child_refs=frozenset(),
            on_behalf_of_user_id=user.actor.id,
            allowed_operations=ASSISTANT_OPERATIONS,
        )
        await self.base.m01.record_run_scope(user, run_id, scope)
        ctx: TenantContext = (await self.base.m01.claim_run(tenant, run_id)).ctx
        return ctx

    def settings_revision(self, ctx: TenantContext, slug: str) -> int:
        row = self.base.su.execute(
            "SELECT revision FROM m05_tools.api_catalogue_settings "
            "WHERE tenant_id = %s AND slug = %s",
            (to_uuid(ctx.tenant_id, "ten"), slug),
        ).fetchone()
        return 1 if row is None else int(row[0])

    async def approved_import(
        self, run: TenantContext, slug: str, body: CatalogueImportIn, *, approved: bool = True
    ) -> str:
        revision = self.settings_revision(run, slug)
        view = await self.service.approval_view(run, slug, revision, body)
        action_id = new_id("pa")
        self.approvals.actions[action_id] = _Action(
            run_actor=run.actor.id,
            call=ConfirmedCall(
                operation_id=IMPORT_OPERATION_ID,
                target_kind=CATALOGUE_TARGET_KIND,
                target_id=slug,
                revision=revision,
            ),
            content_hash=view.content_hash,
            approved=approved,
        )
        return action_id

    async def lose_next_answer_after_consume(self) -> None:
        self.service.lose_next = True
