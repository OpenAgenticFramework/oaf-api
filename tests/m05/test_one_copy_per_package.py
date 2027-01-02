# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Tools pinned together can be mounted in one box (oaf-api#230).

A tool version's row names the copy of the package that registered it first. ``http.get`` came with
one release of ``oaf/builtin`` and ``web.fetch`` 2 with a later one, so an agent with both was
pinned to two copies, and the box refuses two copies that declare the same tool version.
"""

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from oaf_kernel.contracts.m05_tools import PinnedTool, ToolRef
from oaf_kernel.errors import ApiError
from oaf_kernel.testing.m05_packages import sample_manifest, signed_package

from tests.m05.harness import RealToolsHarness
from tests.m05.platform_packages import PlatformInstaller, signed_mount

_TOOL: dict[str, Any] = {
    "description": "A tool.",
    "input_schema": {"type": "object"},
    "output_schema": {"type": "object"},
    "effect": "read",
}


def _manifest(package: str, version: str, *tools: tuple[str, int]) -> dict[str, Any]:
    declared = [dict(_TOOL, name=name, schema_version=v) for name, v in tools]
    return sample_manifest(name=package, version=version, tools=declared)


def _ref(tool_id: str, schema_version: int = 1) -> ToolRef:
    return ToolRef(tool_id=tool_id, schema_version=schema_version)


def _copies(pins: list[PinnedTool]) -> list[tuple[str, int, str | None, str | None]]:
    return [(p.tool_id, p.schema_version, p.package_version, p.identity_digest) for p in pins]


class Platform:
    """``oaf/builtin`` releases, installed one after another as an upgraded install has them."""

    def __init__(self, tools: RealToolsHarness, root: Path) -> None:
        self.installer = PlatformInstaller(tools.install.url("oaf_owner", tools.database), root)

    async def release(self, version: str, *tools: tuple[str, int]) -> str:
        digest = signed_mount(self.installer.mounts, _manifest("oaf/builtin", version, *tools))
        await self.installer.run()
        return digest


@pytest.fixture
async def platform(tools: RealToolsHarness, tmp_path: Path) -> AsyncIterator[Platform]:
    made = Platform(tools, tmp_path / "platform")
    try:
        yield made
    finally:
        await made.installer.close()


async def test_platform_tools_of_two_releases_are_pinned_to_one_copy(
    tools: RealToolsHarness, platform: Platform
) -> None:
    old = await platform.release("0.1.5", ("http.get", 1), ("web.fetch", 1))
    new = await platform.release("0.1.8", ("http.get", 1), ("web.fetch", 2))
    ctx = await tools.context("t1", "session", "owner")

    pins = await tools.tools.pin_tools(ctx, [_ref("web.fetch", 2), _ref("http.get")])

    assert _copies(pins) == [("web.fetch", 2, "0.1.8", new), ("http.get", 1, "0.1.8", new)]
    # Alone, or with tools of its own copy, a pin is what it was.
    assert _copies(await tools.tools.pin_tools(ctx, [_ref("http.get")])) == [
        ("http.get", 1, "0.1.5", old)
    ]


async def test_a_later_release_does_not_change_the_copy_chosen(
    tools: RealToolsHarness, platform: Platform
) -> None:
    """By version and not by text: 0.1.10 sorts before 0.1.9 as a string."""
    await platform.release("0.1.5", ("http.get", 1))
    await platform.release("0.1.9", ("http.get", 1), ("web.fetch", 2))
    ctx = await tools.context("t1", "session", "owner")
    refs = [_ref("http.get"), _ref("web.fetch", 2)]
    before = await tools.tools.pin_tools(ctx, refs)

    await platform.release("0.1.10", ("http.get", 1), ("web.fetch", 2))

    assert {p.package_version for p in before} == {"0.1.9"}
    assert await tools.tools.pin_tools(ctx, refs) == before


async def test_platform_copies_that_do_not_clash_stay_as_they_are(
    tools: RealToolsHarness, platform: Platform
) -> None:
    """Even once a release holds both tools: those pins start in one box, so nothing moves."""
    await platform.release("0.1.5", ("http.get", 1))
    await platform.release("0.1.8", ("web.fetch", 2))
    await platform.release("0.1.9", ("http.get", 1), ("web.fetch", 2))
    ctx = await tools.context("t1", "session", "owner")

    pins = await tools.tools.pin_tools(ctx, [_ref("http.get"), _ref("web.fetch", 2)])

    assert [p.package_version for p in pins] == ["0.1.5", "0.1.8"]


async def test_platform_tools_no_copy_holds_together_are_refused_by_name(
    tools: RealToolsHarness, platform: Platform
) -> None:
    await platform.release("0.1.5", ("http.get", 1), ("web.fetch", 1))
    await platform.release("0.1.8", ("http.get", 1), ("web.fetch", 2))
    ctx = await tools.context("t1", "session", "owner")

    with pytest.raises(ApiError) as refused:
        await tools.tools.pin_tools(ctx, [_ref("web.fetch", 1), _ref("web.fetch", 2)])

    assert (refused.value.code, refused.value.status) == ("package.version_conflict", 409)
    assert refused.value.details == {
        "package": "oaf/builtin",
        "tools": [
            {"tool_id": "web.fetch", "schema_version": 1, "package_version": "0.1.5"},
            {"tool_id": "web.fetch", "schema_version": 2, "package_version": "0.1.8"},
        ],
    }


async def test_another_publishers_pins_are_refused_when_they_clash_and_never_moved(
    tools: RealToolsHarness, tmp_path: Path
) -> None:
    op = await tools.operator_context()
    for version, names in (
        ("1.0.0", ["acme.echo"]),
        ("1.1.0", ["acme.echo", "acme.find"]),
        ("1.2.0", ["acme.other"]),
    ):
        manifest = _manifest("acme/echo", version, *((name, 1) for name in names))
        signed = signed_package(tmp_path / version, manifest)
        await tools.install_package(op, signed.archive, [signed.signature], [signed.certificate])
    ctx = await tools.context("t1", "session", "owner")

    with pytest.raises(ApiError) as refused:
        await tools.tools.pin_tools(ctx, [_ref("acme.echo"), _ref("acme.find")])
    assert refused.value.code == "package.version_conflict"
    assert [t["tool_id"] for t in refused.value.details["tools"]] == ["acme.echo", "acme.find"]

    # Two copies with no tool version in common start in one box today, so they stay as they are.
    apart = await tools.tools.pin_tools(ctx, [_ref("acme.echo"), _ref("acme.other")])
    assert [p.package_version for p in apart] == ["1.0.0", "1.2.0"]
