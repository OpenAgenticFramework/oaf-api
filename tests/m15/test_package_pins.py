# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An assistant run's box start reads its own pinned ``oaf/assistant`` copy (oaf-api#559).

An assistant run's credential resolves to the user it acts for, not to a run, so M5's
``package_mounts`` and M18's package objects refused it (403) and no assistant box started. They now
take an assistant run's pins from M15: the ``tool_pins`` fixed on the conversation row of the
credential's own run, and nothing else.

Each refusal is paired with its admitted case, over the real resolver, the real M15 rows, the real
catalogue and the real stored objects of a signed platform install:

* the run's own pinned copy is answered, by both reads;
* another assistant run's pinned copy is not (two runs fixed on two copies);
* a package outside the run's ``tool_pins`` is not;
* a ``run`` credential acting for a user whose scope is not an assistant run's is refused;
* a run whose pins are not fixed yet is ``platform.unavailable``, never "pins nothing".
"""

import uuid
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import ToolQuery, ToolRef
from oaf_kernel.contracts.m09_orchestrator import PackagePin
from oaf_kernel.contracts.m18_files import FilesInternalV1, GetInstallationObjectForRun
from oaf_kernel.db import bind_credential
from oaf_kernel.db.scope import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.pagination import PageParams

from oaf_api.m05_tools.catalogue import PostgresToolCatalogue
from oaf_api.m05_tools.run_packages import RunPackageMounts
from oaf_api.m05_tools.types import ToolSummaryPage
from oaf_api.m15_assistant.definition import package_tools
from oaf_api.m15_assistant.service import AssistantRunPackagePins, read_definition
from oaf_api.m18_files import internal as m18_internal
from oaf_api.m18_files.installation import PostgresInstallationObjects
from oaf_api.m18_files.internal import FilesInternal
from oaf_api.m18_files.store_local import LocalDiskStore
from tests.m15.harness import RealAssistantHarness
from tests.runner_listener import RunnerListener

pytestmark = pytest.mark.asyncio

ASSISTANT = "oaf/assistant"


class _AgentPinsNotAsked:
    """M9's ``get_run_pins``, which no assistant run's credential may reach."""

    def __init__(self) -> None:
        self.asked: list[str] = []

    async def packages(self, ctx: TenantContext) -> list[PackagePin]:
        self.asked.append(ctx.actor.id)
        return []


class _NoPins:
    async def pinned_digests(self, ctx: Any, run_id: str) -> frozenset[str]:
        return frozenset()


async def _code(call: Any) -> str:
    try:
        await call
    except ApiError as refused:
        return refused.code
    raise AssertionError("the call was not refused")


def _reads(harness: RealAssistantHarness) -> tuple[RunPackageMounts, FilesInternal, Any]:
    agent_pins = _AgentPinsNotAsked()
    mounts = RunPackageMounts(
        agent_pins,
        PostgresToolCatalogue(harness.engine),
        AssistantRunPackagePins(harness.engine, harness.m01.authorizer),
    )
    platform = harness._platform
    assert platform is not None
    objects = PostgresInstallationObjects(
        harness.engine,
        store=LocalDiskStore(platform.files_dir).installation(),
        pins=_NoPins(),
    )
    files = FilesInternal(None, mounts, objects)  # type: ignore[arg-type]
    return mounts, files, agent_pins


async def _object(files: FilesInternal, run: TenantContext, digest: str) -> Any:
    token = current_tenant_context.set(run)
    try:
        return await files.get_installation_object_for_run(
            GetInstallationObjectForRun(
                package_digest=digest,
                kind="extension_archive",
                identity_digest=digest,
                offset=0,
                length=64,
            )
        )
    finally:
        current_tenant_context.reset(token)


async def _defined_run(harness: RealAssistantHarness, user: TenantContext) -> TenantContext:
    """An assistant run whose first definition has fixed its ``tool_pins``."""
    conv = await harness.assistant.start_conversation(user, "build_agent", None)
    run = await harness.run_context_of(conv.id)
    await read_definition(harness.engine, harness.m01.authorizer, run, conv.run_id)
    return run


async def test_an_assistant_run_reads_its_own_pinned_copy_and_no_other(
    harness: RealAssistantHarness,
) -> None:
    first = await harness.install_assistant_package("1.0.0")
    ana = await harness.person("usr_ana", "t1")
    old_run = await _defined_run(harness, ana)
    newer = await harness.install_assistant_package("1.1.0")
    new_run = await _defined_run(harness, ana)
    assert old_run.actor.kind == "user" and old_run.source == "assistant"
    mounts, files, agent_pins = _reads(harness)
    pin_first = PackagePin(package=ASSISTANT, version="1.0.0", identity_digest=first)
    pin_newer = PackagePin(package=ASSISTANT, version="1.1.0", identity_digest=newer)

    # Admitted: each run's own frozen copy, by the mounts read and the object read.
    [mount] = await mounts.mounts(old_run, [pin_first])
    assert mount.identity_digest == first
    assert (await mounts.pinned_mount(old_run, first)) is not None
    chunk = await _object(files, old_run, first)
    assert chunk.size > 0
    [mount] = await mounts.mounts(new_run, [pin_newer])
    assert mount.identity_digest == newer

    # Another run's package: the newer copy is installed, and pinned by the other run only.
    assert await _code(mounts.mounts(old_run, [pin_newer])) == "package.not_found"
    assert await _code(mounts.mounts(old_run, [pin_first, pin_newer])) == "package.not_found"
    assert await mounts.pinned_mount(old_run, newer) is None
    assert await _code(_object(files, old_run, newer)) == "installation_object.not_pinned"
    assert await _code(mounts.mounts(new_run, [pin_first])) == "package.not_found"

    # A package not in the run's pins: another name, and the pinned name at another digest.
    stranger = PackagePin(package="acme/echo", version="1.0.0", identity_digest=newer)
    forged = PackagePin(package=ASSISTANT, version="1.0.0", identity_digest=newer)
    for asked in (stranger, forged):
        assert await _code(mounts.mounts(old_run, [asked])) == "package.not_found", asked
    assert await mounts.pinned_mount(old_run, "sha256:" + "e" * 64) is None

    # M9 was never asked on behalf of an assistant run.
    assert agent_pins.asked == []


async def test_a_run_acting_for_a_user_that_is_not_an_assistant_run_is_refused(
    harness: RealAssistantHarness,
) -> None:
    digest = await harness.install_assistant_package("1.0.0")
    ana = await harness.person("usr_ana", "t1")
    mounts, files, agent_pins = _reads(harness)
    pin = PackagePin(package=ASSISTANT, version="1.0.0", identity_digest=digest)
    # The control: an assistant run of the same user is admitted to the same pin.
    assistant_run = await _defined_run(harness, ana)
    assert [m.identity_digest for m in await mounts.mounts(assistant_run, [pin])] == [digest]

    # A run scope acting for ``ana`` whose pin is an agent version's, not the assistant's.
    run = uuid.uuid4()
    harness.su.execute(
        "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by, "
        "on_behalf_of_user_id) VALUES (%s, %s, %s, %s, %s)",
        (to_uuid(ana.tenant_id, "ten"), run, "agent:agt_planted:1", ana.actor.id, ana.actor.id),
    )
    on_behalf = await harness.m01.resolve_bearer(harness.m01._seed("run", ana.tenant_id, run))
    assert on_behalf.actor.kind == "user" and on_behalf.source == "assistant"
    for call in (mounts.mounts(on_behalf, [pin]), mounts.pinned_mount(on_behalf, digest)):
        assert await _code(call) == "auth.credential_kind_not_accepted"
    assert await _code(_object(files, on_behalf, digest)) == "auth.credential_kind_not_accepted"
    # A session of the user is no run at all.
    assert await _code(mounts.mounts(ana, [pin])) == "auth.credential_kind_not_accepted"
    assert await _code(_object(files, ana, digest)) == "auth.credential_kind_not_accepted"
    assert agent_pins.asked == []


async def test_a_run_whose_pins_are_not_fixed_is_unavailable_not_pinless(
    harness: RealAssistantHarness,
) -> None:
    digest = await harness.install_assistant_package("1.0.0")
    ana = await harness.person("usr_ana", "t1")
    conv = await harness.assistant.start_conversation(ana, "build_agent", None)
    run = await harness.run_context_of(conv.id)  # never defined: ``tool_pins`` is NULL
    mounts, _, _ = _reads(harness)
    pin = PackagePin(package=ASSISTANT, version="1.0.0", identity_digest=digest)
    assert await _code(mounts.mounts(run, [pin])) == "platform.unavailable"
    assert await _code(mounts.pinned_mount(run, digest)) == "platform.unavailable"
    # The control: once the first definition fixes them, the same run is admitted.
    await read_definition(harness.engine, harness.m01.authorizer, run, conv.run_id)
    assert [m.identity_digest for m in await mounts.mounts(run, [pin])] == [digest]


async def test_over_the_listener_with_the_runners_forwarded_source(
    harness: RealAssistantHarness,
) -> None:
    """The box start as the runner makes it: service ``runner``, the run's own credential, and the
    runner's forwarded source (``system``), which the listener puts on the context in place of the
    resolver's ``assistant``. The E2E box start was refused on exactly that until the source
    stopped deciding."""
    digest = await harness.install_assistant_package("1.0.0")
    newer = await harness.install_assistant_package("1.1.0")
    ana = await harness.person("usr_ana", "t1")
    conv = await harness.assistant.start_conversation(ana, "build_agent", None)
    run = await harness.run_context_of(conv.id)
    await read_definition(harness.engine, harness.m01.authorizer, run, conv.run_id)
    pinned = (await mounts_of(harness, run))[0]
    mounts, files, _ = _reads(harness)
    served = RunnerListener(harness.engine, harness.database)
    no_files: Any = None
    m18_internal.mount(
        served.app.state.internal, files=no_files, packages=mounts, objects=files._objects
    )
    try:
        client: FilesInternalV1 = served.client(FilesInternalV1, "runner")
        as_runner = run.model_copy(update={"source": "system"})

        def ask(package: str) -> GetInstallationObjectForRun:
            return GetInstallationObjectForRun(
                package_digest=package,
                kind="extension_archive",
                identity_digest=package,
                offset=0,
                length=64,
            )

        with bind_credential(as_runner):
            chunk = await client.get_installation_object_for_run(ask(pinned))
            assert chunk.size > 0
            other = newer if pinned == digest else digest
            assert await _code(client.get_installation_object_for_run(ask(other))) == (
                "installation_object.not_pinned"
            )
    finally:
        await served.close()


async def mounts_of(harness: RealAssistantHarness, run: TenantContext) -> list[str]:
    """The identity digests of the run's own fixed ``tool_pins``, as M15 reads them."""
    reader = AssistantRunPackagePins(harness.engine, harness.m01.authorizer)
    return [p.identity_digest or "" for p in await reader.packages(run)]


async def test_the_assistants_tools_are_listed_as_its_own_and_never_pinned(
    harness: RealAssistantHarness,
) -> None:
    """oaf-api#175, over the real signed package: ``listTools`` marks every tool of
    ``oaf/assistant`` and no other, so a page can leave them out of its picker and still name them;
    ``pin_tools`` refuses each, saying why, while a built-in still pins."""
    ana = await harness.person("ana", "t1")
    await harness.install_assistant_package("9.0.0")
    catalogue = PostgresToolCatalogue(harness.engine)
    found = await catalogue.find_tools(ana, ToolQuery(), PageParams(limit=200))
    assert found.next_cursor is None
    page = ToolSummaryPage(items=found.items)  # type: ignore[arg-type]  # as the route does
    marked = {t.tool_id for t in page.items if t.assistant_only}
    assert marked == package_tools()
    others = [t for t in page.model_dump(mode="json")["items"] if t["tool_id"] not in marked]
    assert others and all("assistant_only" not in t for t in others)

    builtin = ToolRef(tool_id="files.read", schema_version=1)
    for tool_id in sorted(marked):
        ref = ToolRef(tool_id=tool_id, schema_version=1)
        with pytest.raises(ApiError) as refused:
            await catalogue.pin_tools(ana, [builtin, ref])
        assert (refused.value.code, refused.value.details) == (
            "tool.not_found",
            {"tool_id": tool_id, "reason": "assistant_only"},
        )
        # A run's page still reads what the tool is.
        assert (await catalogue.describe_tool(ana, ref)).tool_id == tool_id
    assert [p.tool_id for p in await catalogue.pin_tools(ana, [builtin])] == ["files.read"]
