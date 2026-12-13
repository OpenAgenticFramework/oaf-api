# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M5's static built-in catalogue and shipped connection kinds (S10-1, S10-2), with no database.

The catalogue reads no table -- it is installation data shipped in the package -- so everything
it decides is measurable here: which tools exist, what a pin carries, what is refused, which
credential kinds each operation admits, and that the shipped ``github_token`` row is the kernel's
own field for field. The connection operations, which do read a table, are ``tests/m05``'s.
"""

import hashlib
import json
from importlib import resources
from typing import Any

import pytest
from jsonschema import Draft202012Validator, ValidationError
from oaf_kernel.context import Actor, CredentialKind, TenantContext
from oaf_kernel.contracts.m05_tools import (
    BUILTIN_TOOL_IDS,
    GITHUB_TOKEN,
    ConnectionInfo,
    ToolQuery,
    ToolRef,
    route_specs_for,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id
from oaf_kernel.pagination import PageParams
from pydantic import SecretStr

from oaf_api.m05_tools import catalogue
from oaf_api.m05_tools.catalogue import (
    BUILTIN_TOOLS,
    StaticToolCatalogue,
    load_tools,
)
from oaf_api.m05_tools.kinds import KINDS, load_kinds
from tests.m05.allowlist import assert_github_allowlist, leaked

TENANT = new_id("ten")


def _ctx(kind: CredentialKind = "session", tenant: str = TENANT) -> TenantContext:
    actor_kind = {"session": "user", "api_key": "api_key", "run": "run"}.get(kind, "publisher")
    return TenantContext(
        tenant_id=tenant,
        actor=Actor(kind=actor_kind, id=new_id({"user": "usr"}.get(actor_kind, "key"))),  # type: ignore[arg-type]
        credential=kind,
        credential_hash=SecretStr("not-a-real-hash"),
        source="ui",
        request_id="req-m05",
    )


async def _code(awaitable: object) -> str | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


def _shipped_bytes(name: str) -> bytes:
    return resources.files(catalogue.__package__).joinpath(name).read_bytes()


def _shipped(name: str) -> Any:
    return json.loads(_shipped_bytes(name))


async def test_builtin_catalogue_lists_six_tools() -> None:
    """``find_tools`` lists exactly the six built-in tools, each at schema version 1, built in and
    with the effect and connection kind S10-2 and S30-5 table; nothing else is in the catalogue."""
    page = await StaticToolCatalogue().find_tools(_ctx(), ToolQuery(), PageParams(limit=50))
    assert page.next_cursor is None
    got = {(t.tool_id, t.schema_version, t.source, t.effect, t.connection_kind) for t in page.items}
    assert got == {
        ("files.list", 1, "builtin", "read", None),
        ("files.read", 1, "builtin", "read", None),
        ("files.write", 1, "builtin", "read", None),
        ("git.open_pull_request", 1, "builtin", "write_act", "github_token"),
        ("github.get_pull_request_files", 1, "builtin", "read", "github_token"),
        ("github.post_pull_request_review", 1, "builtin", "write_act", "github_token"),
    }
    assert {t.tool_id for t in page.items} == set(BUILTIN_TOOL_IDS)


async def test_pin_tools_refuses_unknown_tool_or_version() -> None:
    """A pin resolves to the tool's immutable version with no package (S10-2); an unknown tool
    or schema version refuses the **whole** list, so a publish never freezes part of it."""
    tools = StaticToolCatalogue()
    ctx = _ctx()
    pins = await tools.pin_tools(
        ctx, [ToolRef(tool_id=t, schema_version=1) for t in BUILTIN_TOOL_IDS]
    )
    assert [(p.tool_id, p.schema_version) for p in pins] == [(t, 1) for t in BUILTIN_TOOL_IDS]
    assert all((p.package, p.package_version, p.identity_digest) == (None,) * 3 for p in pins)

    good = ToolRef(tool_id="files.read", schema_version=1)
    unknown_tool = ToolRef(tool_id="shell.run", schema_version=1)
    unknown_version = ToolRef(tool_id="files.read", schema_version=2)
    assert await _code(tools.pin_tools(ctx, [good, unknown_tool])) == "tool.not_found"
    assert await _code(tools.pin_tools(ctx, [good, unknown_version])) == "tool.version_not_found"
    # describe_tool answers the same two codes.
    assert await _code(tools.describe_tool(ctx, unknown_tool)) == "tool.not_found"
    assert await _code(tools.describe_tool(ctx, unknown_version)) == "tool.version_not_found"


async def test_describe_returns_the_shipped_descriptor() -> None:
    tools = StaticToolCatalogue()
    for shipped in BUILTIN_TOOLS:
        described = await tools.describe_tool(_ctx("api_key"), shipped.ref())
        assert described == shipped
    assert tools.versions_of("git.open_pull_request") == (1,)
    latest = await tools.latest_tool(_ctx(), "git.open_pull_request")
    assert latest.effect == "write_act" and latest.connection_kind == "github_token"


def test_every_shipped_schema_is_a_valid_object_schema() -> None:
    """``oaf-box`` validates each call's input and output against these, so a schema that is not
    valid JSON Schema would refuse every call of its tool at run time."""
    for tool in BUILTIN_TOOLS:
        for schema in (tool.input_schema, tool.output_schema):
            Draft202012Validator.check_schema(schema)
            assert schema["type"] == "object" and schema["additionalProperties"] is False
    files_write = next(t for t in BUILTIN_TOOLS if t.tool_id == "files.write")
    Draft202012Validator(files_write.input_schema).validate({"path": "a.txt", "content": "x"})
    with pytest.raises(ValidationError):
        Draft202012Validator(files_write.input_schema).validate({"path": "a.txt"})


def test_load_tools_refuses_a_defective_file() -> None:
    """The loader's own checks, each planted once: a non-built-in tool, a version listed twice."""
    shipped = _shipped("builtin_tools.json")
    tools = list(shipped)
    # A well-formed extension descriptor (the kernel refuses one that names no package, since
    # oaf-kernel#167), so what refuses it here is the loader's own check.
    extension = dict(
        tools[0],
        source="extension",
        package="acme/tools",
        package_version="1.0.0",
        identity_digest="sha256:" + "0" * 64,
    )
    with pytest.raises(ValueError, match="built-in tools only"):
        load_tools([extension])
    with pytest.raises(ValueError, match="listed twice"):
        load_tools([tools[0], tools[0]])
    not_an_object = dict(tools[0], input_schema={"type": "string"})
    with pytest.raises(ValueError, match="describe objects"):
        load_tools([not_an_object])


#: sha256 of oaf-box's ``src/oaf_box/tools/builtin_tools.json`` at oaf-box main ``4605dab``
#: (oaf-box#19, S35, merged; it adds the reviewer's two tools to oaf-box#16's four), the single
#: source of the six tools' descriptors. oaf-api ships it byte for byte.
#: A change there is copied here with this pin, in the same pull request; a copy that drifted on
#: its own fails this test.
OAF_BOX_BUILTIN_TOOLS_SHA256 = "9f16ffec701f252d4d4217d39234a134a8538460138acd1037f8aab657e0b479"


def test_builtin_tools_are_oaf_boxs_file_byte_for_byte() -> None:
    digest = hashlib.sha256(_shipped_bytes("builtin_tools.json")).hexdigest()
    assert digest == OAF_BOX_BUILTIN_TOOLS_SHA256


def test_route_specs_for_the_shipped_kind_carry_the_exact_allowlist() -> None:
    """The service expands the **shipped** kind (``KINDS``), so its allowlist is
    asserted here entry by entry, with the requests it must refuse, independently of the kernel
    equality below."""
    info = ConnectionInfo(
        connection_id="conn_" + "1" * 32,
        name="Website",
        kind="github_token",
        status="untested",
        repository="acme/website",
        secret_id="sec_" + "2" * 32,
    )
    fixed = KINDS["github_token"].kernel_spec()
    assert fixed is not None
    specs = list(route_specs_for(info, fixed))
    assert_github_allowlist(specs, info.connection_id, "acme/website")
    assert leaked("ghp_x", [s.model_dump_json() for s in specs]) == []


def test_shipped_github_token_kind_is_the_kernels() -> None:
    """``kinds.json``'s ``github_token`` is the kernel's ``GITHUB_TOKEN`` field for field, so the
    exact allowlist the broker enforces (S10-1) cannot drift from the contract's."""
    assert KINDS["github_token"].kernel_spec() == GITHUB_TOKEN


def test_shipped_kinds_are_phase_3s() -> None:
    """The phase 3 seed (oaf-api#42): no LLM provider (R3, R22, so no ``aws_key_pair``); **no
    kind enters the box**: ``imap_smtp`` is brokered over the mail routes and never mintable
    (P3S-4 superseded by P4S-42, built for OpenAgenticFramework#668); the OAuth
    kinds are mintable; ``github_token`` and the three OAuth kinds (oaf-api#43, after
    oaf-kernel#188) have fixed allowlists the kernel expands."""
    assert set(KINDS) == {
        "github_token",
        "http_api_key",
        "http_bearer",
        "http_basic",
        "gmail",
        "google_calendar",
        "github_oauth",
        "imap_smtp",
        "serpapi",
        "yt2txt",
    }
    assert {k for k, d in KINDS.items() if d.can_enter_box} == set()
    assert {k for k, d in KINDS.items() if d.delivery == "injected"} == set()
    imap = KINDS["imap_smtp"]
    assert (imap.delivery, imap.mintable, imap.mail_routes) == ("brokered", False, True)
    assert {k for k, d in KINDS.items() if d.mail_routes} == {"imap_smtp"}
    mintable = {k for k, d in KINDS.items() if d.mintable}
    assert mintable == {"gmail", "google_calendar", "github_oauth"}
    assert {k for k, d in KINDS.items() if d.kernel_spec() is not None} == {
        "github_token",
        "gmail",
        "google_calendar",
        "github_oauth",
        "serpapi",
        "yt2txt",
    }
    assert all(d.secret_hosts or d.hosts_from for d in KINDS.values())


def test_load_kinds_refuses_mail_routes_that_are_not_brokered_from_the_two_hosts() -> None:
    entry = KINDS["imap_smtp"].model_dump(mode="json")
    for change in (
        {"delivery": "injected", "can_enter_box": True},
        {"hosts_from": ["imap_host"]},
        {"optional_settings": ["imap_host", "smtp_host"]},
        {"optional_settings": ["base_url"]},
    ):
        with pytest.raises(ValueError):
            load_kinds({"kinds": [{**entry, **change}]})


def test_load_kinds_refuses_any_kind_that_would_enter_the_box() -> None:
    """OpenAgenticFramework#668 (the fix for #713): no connection secret is written into a box,
    so a kind that can enter one, or is delivered ``injected``, is a release defect and fails at
    load -- brokered or not, with routes or without. This replaces, for the real module, the two
    kernel suite names that need such a kind (M05 amendment of 2026-12-02, point 4)."""
    for base in ("github_token", "imap_smtp", "http_basic"):
        entry = KINDS[base].model_dump(mode="json")
        for change in (
            {"can_enter_box": True},
            {"delivery": "injected"},
            {
                "delivery": "injected",
                "can_enter_box": True,
                "route_templates": [],
                "mail_routes": False,
            },
        ):
            with pytest.raises(ValueError, match="no kind enters the box"):
                load_kinds({"kinds": [{**entry, **change}]})


async def test_find_tools_filters_and_pages() -> None:
    tools = StaticToolCatalogue()
    ctx = _ctx()
    write_act = await tools.find_tools(ctx, ToolQuery(effect="write_act"), PageParams())
    assert {t.tool_id for t in write_act.items} == {
        "git.open_pull_request",
        "github.post_pull_request_review",
    }
    by_kind = await tools.find_tools(ctx, ToolQuery(connection_kind="github_token"), PageParams())
    assert {t.tool_id for t in by_kind.items} == {
        "git.open_pull_request",
        "github.get_pull_request_files",
        "github.post_pull_request_review",
    }
    searched = await tools.find_tools(ctx, ToolQuery(q="FILE"), PageParams())
    assert {t.tool_id for t in searched.items} == {
        "files.list",
        "files.read",
        "files.write",
        "github.get_pull_request_files",
    }
    assert (await tools.find_tools(ctx, ToolQuery(source="mcp"), PageParams())).items == []

    first = await tools.find_tools(ctx, ToolQuery(), PageParams(limit=4))
    assert len(first.items) == 4 and first.next_cursor is not None
    second = await tools.find_tools(ctx, ToolQuery(), PageParams(limit=4, cursor=first.next_cursor))
    assert len(second.items) == 2 and second.next_cursor is None
    seen = [t.tool_id for t in (*first.items, *second.items)]
    assert sorted(seen) == sorted(BUILTIN_TOOL_IDS) and len(set(seen)) == 6
    # A cursor of another tenant's is refused, not followed.
    other = _ctx(tenant=new_id("ten"))
    assert await _code(
        tools.find_tools(other, ToolQuery(), PageParams(cursor=first.next_cursor))
    ) == ("request.bad_cursor")


@pytest.mark.parametrize(
    ("operation", "admitted", "refused"),
    [
        ("find", ("session", "api_key", "run"), ("delegation", "job")),
        ("pin", ("session", "api_key", "delegation"), ("run", "job")),
    ],
)
async def test_each_operation_admits_only_its_credential_kinds(
    operation: str, admitted: tuple[CredentialKind, ...], refused: tuple[CredentialKind, ...]
) -> None:
    """M05 section 2's callers table: a run lists and describes tools, and never pins them; a
    delegation pins at publish into a buyer and does not browse."""
    tools = StaticToolCatalogue()
    ref = ToolRef(tool_id="files.read", schema_version=1)

    def call(kind: CredentialKind) -> object:
        if operation == "find":
            return tools.find_tools(_ctx(kind), ToolQuery(), PageParams())
        return tools.pin_tools(_ctx(kind), [ref])

    for kind in admitted:
        assert await _code(call(kind)) is None, kind
    for kind in refused:
        assert await _code(call(kind)) == "auth.credential_kind_not_accepted", kind


def test_oauth_kinds_route_through_their_own_host_with_id_as_whole_segments() -> None:
    """oaf-api#43 after oaf-kernel#188: each OAuth kind has one template on a host of its own
    ``secret_hosts``, its token set's ``access_token`` as ``Bearer``, and exact entries whose
    placeholders are whole segments. ``{id}`` admits one bounded segment and nothing that could
    climb out of it: not ``..``, an encoded slash, a slash, or an empty segment."""
    from urllib.parse import urlsplit

    from oaf_kernel.contracts.m10_runner import ID_PLACEHOLDER, NUMBER_PLACEHOLDER

    for slug in ("gmail", "google_calendar", "github_oauth"):
        kind = KINDS[slug]
        [template] = kind.route_templates
        assert urlsplit(template.base_url).hostname in kind.secret_hosts, slug
        assert (template.inject_header, template.inject_scheme) == ("Authorization", "Bearer")
        assert kind.secret_fields[0] == "access_token"
        placeholders = 0
        for entry in template.allowed:
            for segment in entry.path.split("/"):
                if "{" in segment or "}" in segment:
                    assert segment in (ID_PLACEHOLDER, NUMBER_PLACEHOLDER), (slug, entry.path)
                    placeholders += 1
        assert placeholders, slug
    [message] = [
        e
        for e in KINDS["gmail"].route_templates[0].allowed
        if e.method == "GET" and e.path == "/gmail/v1/users/me/messages/{id}"
    ]
    assert message.admits("GET", "/gmail/v1/users/me/messages/18c2f0a1b2", [("format", "full")])
    for refused in (
        "/gmail/v1/users/me/messages/..",
        "/gmail/v1/users/me/messages/a%2Fb",
        "/gmail/v1/users/me/messages/a/b",
        "/gmail/v1/users/me/messages/",
    ):
        assert not message.admits("GET", refused, []), refused
    assert not message.admits("DELETE", "/gmail/v1/users/me/messages/18c2f0a1b2", [])
    assert not message.admits("GET", "/gmail/v1/users/me/messages/18c2f0a1b2", [("q", "x")])
    [event] = [
        e for e in KINDS["google_calendar"].route_templates[0].allowed if e.method == "PATCH"
    ]
    assert event.admits("PATCH", "/calendar/v3/calendars/me@example.com/events/abc123", [])
