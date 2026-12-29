# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``compatible_tool`` and the re-pin around it (oaf-api#205), without a database: when a newer
schema version of a platform tool serves an old pin's calls unchanged."""

from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m05_tools import PlatformPackage, ReleaseGeneration
from oaf_kernel.definitions import ToolPin

from oaf_api.m06_agents.migrate import compatible_tool, repin_platform_tools

IN = {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}
OUT = {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}


def _with(**fields: Any) -> dict[str, Any]:
    return {**OUT, **fields}


@pytest.mark.parametrize(
    ("new", "expected"),
    [
        ({"input_schema": IN, "output_schema": OUT}, True),
        (
            {
                "input_schema": IN,
                "output_schema": _with(
                    properties={**OUT["properties"], "links": {"type": "array"}}
                ),
            },
            True,
        ),
        (
            {
                "input_schema": IN,
                "output_schema": _with(
                    required=["text", "links"],
                    properties={**OUT["properties"], "links": {"type": "array"}},
                ),
            },
            True,
        ),
        ({"input_schema": {**IN, "required": []}, "output_schema": OUT}, False),
        ({"input_schema": IN, "output_schema": _with(properties={})}, False),
        (
            {"input_schema": IN, "output_schema": _with(properties={"text": {"type": "integer"}})},
            False,
        ),
        ({"input_schema": IN, "output_schema": _with(required=[])}, False),
        ({"input_schema": IN, "output_schema": _with(additionalProperties=False)}, False),
        ({"input_schema": IN, "output_schema": {"type": "string"}}, False),
    ],
    ids=[
        "same",
        "adds-a-field",
        "adds-a-required-field",
        "input-changed",
        "drops-a-field",
        "field-changed",
        "drops-a-requirement",
        "other-keyword",
        "not-an-object",
    ],
)
def test_compatible_tool(new: dict[str, Any], expected: bool) -> None:
    assert compatible_tool({"input_schema": IN, "output_schema": OUT}, new) is expected


@pytest.mark.parametrize(
    ("key", "old", "new", "expected"),
    [
        ("effect", "read", "write", False),
        ("connection_kind", None, "github", False),
        ("accepts_idempotency_key", False, True, False),
        ("description", "Fetch a page.", "Fetch a page and its links.", True),
        ("keywords", ["web"], ["web", "links"], True),
    ],
)
def test_what_the_tool_does_must_not_move(key: str, old: Any, new: Any, expected: bool) -> None:
    base = {"input_schema": IN, "output_schema": OUT, "effect": "read"}
    assert compatible_tool({**base, key: old}, {**base, key: new}) is expected


SOURCE = PlatformPackage(
    publisher="oaf", name="builtin", version="0.1.7", identity_digest="sha256:" + "1" * 64
)
TARGET = PlatformPackage(
    publisher="oaf", name="builtin", version="0.1.10", identity_digest="sha256:" + "2" * 64
)


class Generations:
    def __init__(self, copies: dict[str, dict[tuple[str, int], dict[str, Any]]]) -> None:
        self.copies = copies
        self.asked: list[str] = []

    async def package_tool_schemas(
        self, ctx: TenantContext, package: PlatformPackage
    ) -> dict[tuple[str, int], dict[str, Any]]:
        self.asked.append(package.version)
        return self.copies.get(package.version, {})


def _pin(**update: Any) -> ToolPin:
    return ToolPin(
        package="oaf/builtin",
        package_version=SOURCE.version,
        tool_id="web.fetch",
        schema_version=1,
        identity_digest=SOURCE.identity_digest,
    ).model_copy(update=update)


def _target() -> ReleaseGeneration:
    return ReleaseGeneration.model_construct(
        generation="sha256:" + "9" * 64, platform_packages=(TARGET,)
    )


OLD = {"input_schema": IN, "output_schema": OUT}
NEW = {
    "input_schema": IN,
    "output_schema": _with(properties={**OUT["properties"], "links": {"type": "array"}}),
}


async def _repin(
    copies: dict[str, dict[tuple[str, int], dict[str, Any]]], pin: ToolPin
) -> tuple[list[ToolPin], list[Any]]:
    ctx = TenantContext.model_construct()
    return await repin_platform_tools(ctx, Generations(copies), _target(), [pin])  # type: ignore[arg-type]


async def test_the_newest_compatible_version_is_taken() -> None:
    broken = {"input_schema": {**IN, "required": []}, "output_schema": OUT}
    copies = {
        "0.1.7": {("web.fetch", 1): OLD},
        "0.1.10": {("web.fetch", 2): NEW, ("web.fetch", 3): broken},
    }
    [pin], gaps = await _repin(copies, _pin())
    assert gaps == [] and (pin.schema_version, pin.package_version) == (2, "0.1.10")


async def test_a_pin_still_declared_is_not_compared() -> None:
    gen = Generations({"0.1.10": {("web.fetch", 1): OLD}})
    [pin], gaps = await repin_platform_tools(
        TenantContext.model_construct(), gen, _target(), [_pin()]
    )  # type: ignore[arg-type]
    assert gaps == [] and pin.schema_version == 1 and gen.asked == ["0.1.10"]


async def test_no_newer_version_keeps_the_old_words() -> None:
    _, [gap] = await _repin({"0.1.10": {("other", 1): OLD}}, _pin())
    assert gap.detail == "oaf/builtin 0.1.10 has no schema version 1"


async def test_a_source_copy_not_stored_is_a_gap_that_says_so() -> None:
    _, [gap] = await _repin({"0.1.10": {("web.fetch", 2): NEW}}, _pin())
    assert gap.detail == (
        "oaf/builtin 0.1.10 has web.fetch at schema version 2, and the copy this version was "
        "published with (0.1.7) is not stored to compare"
    )
