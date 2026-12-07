# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The API catalogue against the real M5, M3, M1 and M13 (OpenAgenticFramework#598, part B).

Three groups:

* **The shipped GitHub entry** (contract M05 section 7's two ``DEFERRED`` catalogue names): the
  row ``0021_api_catalogue`` writes, read through ``ShippedDocuments``, which hashes the document
  inside the package, and its negative control, a row whose digest the document does not prove.
* **The suite's six names whose tool ids are this repository's spelling** (``<opi>.<segment>``,
  ``mcp_tool_id``; ``tests/contract/test_m05_catalogue_real.py`` says why), run here with the
  real ids and the kernel's own ``catalogue_entry``.
* **What the routes and the connections add**: ``allows_imported_operations`` is the creator's or
  an admin's, and a catalogue import answers ``OpenApiImport`` over HTTP.
"""

import asyncio
import hashlib
import importlib
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from oaf_kernel.contracts.m05_tools import CatalogueImportIn, ToolQuery, ToolRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m05_tools import REPOSITORY, TOKEN, catalogue_entry

from oaf_api.m05_tools.api_catalogue import PostgresApiCatalogue, ShippedDocuments
from oaf_api.m05_tools.mcp import mcp_tool_id
from oaf_api.m05_tools.types import UpdateConnectionRequest
from tests.dbsupport import Install
from tests.m05.catalogue_harness import RealCatalogueHarness

SHIPPED = Path(__file__).resolve().parents[2] / "src/oaf_api/m05_tools/shipped_apis"
DEMO = "demo"
DIGEST_B = "sha256:" + "b" * 64


@pytest.fixture
async def cat(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[RealCatalogueHarness]:
    h = RealCatalogueHarness(install, fresh_db, tmp_path / "master-keys")
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def _code(awaitable: Any) -> str | None:
    try:
        await awaitable
    except ApiError as exc:
        return exc.code
    return None


def _public(*operations: str, **extra: Any) -> CatalogueImportIn:
    return CatalogueImportIn(operations=operations or ("repos/list-for-org",), **extra)


def _shipped_service(cat: RealCatalogueHarness) -> PostgresApiCatalogue:
    b = cat.base
    return PostgresApiCatalogue(
        b.engine, b.audit, b.m01.authorizer, b.openapi, documents=ShippedDocuments()
    )


# ------------------------------------------------------------------ the shipped GitHub entry


async def test_catalogue_ships_github_with_a_pinned_document_digest(
    cat: RealCatalogueHarness,
) -> None:
    entry = json.loads((SHIPPED / "github.json").read_text())
    body = (SHIPPED / "github.openapi.json").read_bytes()
    assert entry["document_digest"] == "sha256:" + hashlib.sha256(body).hexdigest()
    service = _shipped_service(cat)
    builder = await cat.context("t1", "session", "builder")
    listed = await service.list_entries(builder, "repositories with their stars", PageParams())
    assert [(e.slug, e.server_host, e.document_digest) for e in listed.items] == [
        ("github", "api.github.com", entry["document_digest"])
    ]
    detail = await service.get_entry(builder, "github")
    assert [op.key for op in detail.operations] == [op["key"] for op in entry["operations"]]
    assert all(op.effect == "read" and not op.needs_connection for op in detail.operations)
    # Public data needs no connection: the stars request's operation imports and runs as a tool.
    opi = await service.import_entry(builder, "github", _public())
    tool = await cat.tools().describe_tool(
        builder, ToolRef(tool_id=mcp_tool_id(opi, "repos/list-for-org"), schema_version=1)
    )
    assert tool.connection_kind is None and tool.catalogue_entry == "github"
    assert tool.document_digest == entry["document_digest"] and tool.hosts == ("api.github.com",)
    assert tool.http_call is not None
    assert (tool.http_call.method, tool.http_call.path) == ("GET", "/orgs/{org}/repos")
    assert ("org", "path") in [(p.name, p.where) for p in tool.http_call.parameters]


async def test_catalogue_document_whose_digest_differs_is_refused_and_nothing_is_listed(
    cat: RealCatalogueHarness,
) -> None:
    """The negative control: the same row, its digest one the shipped document does not hash to."""
    service = _shipped_service(cat)
    builder = await cat.context("t1", "session", "builder")
    assert [e.slug for e in (await service.list_entries(builder, None, PageParams())).items] == [
        "github"
    ]
    cat.base.su.execute(
        "UPDATE m05_tools.api_catalogue SET document_digest = %s WHERE slug = 'github'",
        (DIGEST_B,),
    )
    assert (await service.list_entries(builder, None, PageParams())).items == []
    assert await _code(service.get_entry(builder, "github")) == "api_catalogue.not_found"
    refused = service.import_entry(builder, "github", _public())
    assert await _code(refused) == "api_catalogue.not_found"


def test_shipped_entry_is_the_migration_row_exactly() -> None:
    """What ``0021_api_catalogue`` writes is the shipped entry file, byte for value."""
    migration = importlib.import_module("oaf_api.m05_tools.migrations.versions.0021_api_catalogue")
    assert json.loads((SHIPPED / "github.json").read_text()) == migration.GITHUB
    assert len((SHIPPED / "github.openapi.json").read_bytes()) < 4_194_304


# ------------------------------------------------------- the suite's names, with the real ids


async def test_catalogue_import_is_one_import_per_entry_and_connection_and_extends_its_operations(
    cat: RealCatalogueHarness,
) -> None:
    await cat.ship_entry(catalogue_entry())
    builder = await cat.context("t1", "session", "builder")
    first = await cat.catalogue().import_entry(builder, DEMO, _public())
    second = await cat.catalogue().import_entry(builder, DEMO, _public("repos/get"))
    assert first == second
    held = {
        r.openapi_import_id: r.operations
        for r in (await cat.service.get_entry(builder, DEMO)).imports
    }
    assert held == {first: ("repos/get", "repos/list-for-org")}
    found = await cat.tools().find_tools(builder, ToolQuery(q="repositories"), PageParams())
    assert mcp_tool_id(first, "repos/list-for-org") in {t.tool_id for t in found.items}
    other = await cat.context("t2", "session", "builder")
    assert (await cat.service.get_entry(other, DEMO)).imports == ()


async def test_catalogue_import_of_a_private_operation_needs_a_connection_that_allows_imports(
    cat: RealCatalogueHarness,
) -> None:
    await cat.ship_entry(catalogue_entry())
    builder = await cat.context("t1", "session", "builder")
    opi = await cat.catalogue().import_entry(builder, DEMO, _public())
    public = await cat.tools().describe_tool(
        builder, ToolRef(tool_id=mcp_tool_id(opi, "repos/list-for-org"), schema_version=1)
    )
    assert public.connection_kind is None and public.catalogue_entry == DEMO
    refused = cat.catalogue().import_entry(builder, DEMO, _public("repos/list-private"))
    assert await _code(refused) == "api_catalogue.connection_required"
    connection = await cat.create_github_connection(builder, REPOSITORY, TOKEN)
    body = _public("repos/list-private", connection_id=connection)
    assert await _code(cat.catalogue().import_entry(builder, DEMO, body)) == (
        "connection.host_not_allowed"
    )
    await cat.update_connection(
        builder, connection, secret_hosts=["api.github.com", "github.com", "api.example.test"]
    )
    assert await _code(cat.catalogue().import_entry(builder, DEMO, body)) == (
        "connection.imports_not_allowed"
    )
    await cat.update_connection(builder, connection, allows_imported_operations=True)
    private = await cat.catalogue().import_entry(builder, DEMO, body)
    assert private != opi  # one import per (entry, connection)
    tool = await cat.tools().describe_tool(
        builder, ToolRef(tool_id=mcp_tool_id(private, "repos/list-private"), schema_version=1)
    )
    assert tool.connection_kind == "github_token" and TOKEN not in tool.model_dump_json()


async def test_allows_imported_operations_is_the_creators_or_an_admins(
    cat: RealCatalogueHarness,
) -> None:
    creator = await cat.context("t1", "session", "builder")
    connection = await cat.create_github_connection(creator, REPOSITORY, TOKEN)
    other = await cat.context("t1", "session", "builder")
    await cat.base.allow_use(connection, other)
    body = UpdateConnectionRequest(allows_imported_operations=True)
    assert await _code(cat.base.connections.update(other, connection, body)) == (
        "connection.hosts_admin_only"
    )
    done = await cat.base.connections.update(creator, connection, body)
    assert done.allows_imported_operations is True


async def test_catalogue_import_extension_after_a_digest_change_is_refused_unless_it_names_every_held_operation(  # noqa: E501
    cat: RealCatalogueHarness,
) -> None:
    await cat.ship_entry(catalogue_entry())
    builder = await cat.context("t1", "session", "builder")
    opi = await cat.catalogue().import_entry(builder, DEMO, _public())
    ref = ToolRef(tool_id=mcp_tool_id(opi, "repos/list-for-org"), schema_version=1)
    await cat.ship_entry(catalogue_entry(DIGEST_B, list_summary="Changed upstream"))
    refused = cat.catalogue().import_entry(builder, DEMO, _public("repos/get"))
    assert await _code(refused) == "openapi_import.document_changed"
    assert (await cat.tools().describe_tool(builder, ref)).document_digest == "sha256:" + "a" * 64
    await cat.catalogue().import_entry(builder, DEMO, _public("repos/list-for-org", "repos/get"))
    newer = await cat.tools().describe_tool(builder, ToolRef(tool_id=ref.tool_id, schema_version=2))
    assert newer.document_digest == DIGEST_B
    assert (await cat.tools().describe_tool(builder, ref)).document_digest == "sha256:" + "a" * 64


async def test_imported_tool_descriptor_carries_its_http_call_and_document_digest(
    cat: RealCatalogueHarness,
) -> None:
    await cat.ship_entry(catalogue_entry())
    builder = await cat.context("t1", "session", "builder")
    opi = await cat.catalogue().import_entry(builder, DEMO, _public())
    tool = await cat.tools().describe_tool(
        builder, ToolRef(tool_id=mcp_tool_id(opi, "repos/list-for-org"), schema_version=1)
    )
    assert tool.http_call is not None
    assert (tool.http_call.method, tool.http_call.path) == ("GET", "/orgs/{org}/repos")
    assert tool.http_call.server_host == "api.example.test"
    assert tool.hosts == ("api.example.test",)
    assert [(p.name, p.where) for p in tool.http_call.parameters] == [("org", "path")]
    assert tool.document_digest == "sha256:" + "a" * 64 and tool.source == "openapi"


async def test_find_tools_reads_keywords_and_a_plural_matches_its_singular(
    cat: RealCatalogueHarness,
) -> None:
    await cat.ship_entry(catalogue_entry())
    builder = await cat.context("t1", "session", "builder")
    opi = await cat.catalogue().import_entry(builder, DEMO, _public("repos/get"))
    found = await cat.tools().find_tools(builder, ToolQuery(q="stars"), PageParams())
    assert mcp_tool_id(opi, "repos/get") in {t.tool_id for t in found.items}
    listed = await cat.catalogue().list_entries(builder, "organizations", PageParams())
    assert [e.slug for e in listed.items] == [DEMO]


async def test_a_catalogue_import_changes_only_through_the_catalogue(
    cat: RealCatalogueHarness,
) -> None:
    """Its document is the shipped copy, so the document import's operations call refuses it."""
    from oaf_api.m05_tools.openapi_import import SetOpenApiImportOperationsRequest

    await cat.ship_entry(catalogue_entry())
    builder = await cat.context("t1", "session", "builder")
    opi = await cat.catalogue().import_entry(builder, DEMO, _public())
    stored = await cat.base.openapi.get_import(builder, opi)
    assert stored.catalogue_entry == DEMO and stored.document_url is None
    refused = cat.base.openapi.set_operations(
        builder,
        opi,
        SetOpenApiImportOperationsRequest(
            operations=["repos/get"], expected_digest="sha256:" + "0" * 64
        ),
    )
    assert await _code(refused) == "request.validation"


async def test_concurrent_calls_with_one_action_take_one_snapshot_and_one_consume(
    cat: RealCatalogueHarness,
) -> None:
    """The coordinator's rule for #602: step 3 locks the claim row ``FOR UPDATE`` and rechecks it
    is still ``claimed``. The suite's name sees one import id, which a second, idempotent import
    of the same union would also give; here the import happened exactly once: one snapshot, one
    audit entry, one consume."""
    await cat.ship_entry(catalogue_entry())
    run = await cat.assistant_run("t1")
    action = await cat.approved_import(run, DEMO, _public())
    body = _public(approved_action_id=action)
    results = await asyncio.gather(
        *(cat.catalogue().import_entry(run, DEMO, body) for _ in range(4)),
        return_exceptions=True,
    )
    assert all(isinstance(r, str) for r in results), results
    (opi,) = set(results)
    snapshots = cat.base.su.execute(
        "SELECT count(*) FROM m05_tools.openapi_snapshots WHERE openapi_import_id = %s",
        (to_uuid(str(opi), "opi"),),
    ).fetchone()
    assert snapshots is not None and snapshots[0] == 1
    audited = cat.base.su.execute(
        "SELECT count(*) FROM m13_observability.audit_entries "
        "WHERE action = 'openapi_import.catalogue_import' AND target_id = %s",
        (opi,),
    ).fetchone()
    assert audited is not None and audited[0] == 1
    assert cat.approvals.consumed == [action]


@pytest.mark.parametrize(
    "rewrite",
    [
        # A settings change (off, then on) dropped the claim, and a later call with the same
        # action wrote it again at the new revision: same hash, same run, another revision.
        "settings_revision = settings_revision + 2",
        # Written again for another request under the same action id.
        "content_hash = repeat('c', 64)",
        "created_by_run = 'run_someone_else'",
        "document_digest = 'sha256:' || repeat('b', 64)",
    ],
)
async def test_step_three_refuses_a_claim_deleted_and_written_again_since_the_consume(
    cat: RealCatalogueHarness, rewrite: str
) -> None:
    """Step 3 locks the claim row, then checks it is the claim step 2 consumed against (state,
    content hash, creating run, settings revision, document digest), not merely a ``claimed`` row
    under that action id: one written again in between belongs to another approval."""
    await cat.ship_entry(catalogue_entry())
    run = await cat.assistant_run("t1")
    action = await cat.approved_import(run, DEMO, _public())
    su = cat.base.su

    def rewritten() -> None:
        if rewrite.startswith("settings_revision"):
            su.execute(
                "INSERT INTO m05_tools.api_catalogue_settings (tenant_id, slug, enabled, "
                "revision, changed_by) VALUES (%s, %s, true, 3, %s)",
                (to_uuid(run.tenant_id, "ten"), DEMO, run.actor.id),
            )
        row = su.execute(
            "DELETE FROM m05_tools.catalogue_import_claims WHERE approved_action_id = %s "
            "RETURNING tenant_id, slug, content_hash, created_by_run, settings_revision, "
            "document_digest",
            (action,),
        ).fetchone()
        assert row is not None
        su.execute(
            "INSERT INTO m05_tools.catalogue_import_claims (tenant_id, approved_action_id, slug, "
            "content_hash, created_by_run, settings_revision, document_digest, state) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, 'claimed')",
            (row[0], action, *row[1:]),
        )
        su.execute(
            f"UPDATE m05_tools.catalogue_import_claims SET {rewrite} WHERE approved_action_id = %s",
            (action,),
        )

    cat.service.between = rewritten
    refused = cat.catalogue().import_entry(run, DEMO, _public(approved_action_id=action))
    assert await _code(refused) == "pending_action.changed_since_approval"
    imports = su.execute(
        "SELECT count(*) FROM m05_tools.openapi_imports WHERE catalogue_entry = %s", (DEMO,)
    ).fetchone()
    assert imports is not None and imports[0] == 0
    assert cat.approvals.consumed == [action]
