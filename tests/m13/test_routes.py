# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M13's public routes over the real gateway on a real database (oaf-api#9).

The app under test is ``create_app`` — the production API — and nothing else: since oaf-api#196 it
mounts M13's routes itself, over its own audit log, email queue, authorizer and M4 service. So
every request here passes the gateway's own gate: the credential is resolved by M1's resolver out
of the database, and a route that forgot to be mounted through the gateway would be reachable
without one, which the first test is here to catch.

**Usage is planted in M4's own tables**, by the cluster administrator, because the M4 service
``create_app`` builds is the reader under test and the harness's M4 is the kernel fake, which this
app never sees. Planting is setup, not the change under test: what is asserted is what
``getUsage`` makes of M4's rows.

The five operator routes are asserted to answer the **refusal** rather than to serve an
installation-wide report to the callers this file presents, which are refused on identity or
credential kind (this harness's check stands in for the identity half of M1's, see
``tests/m13/harness.py``). What the routes do with an admitted operator, including the recent
second factor, is M1's gate and is measured in ``tests/m01/test_operator.py``.
"""

import csv
import io
import json
import uuid
from collections.abc import AsyncIterator, Mapping
from datetime import timedelta
from typing import Any

import httpx2 as httpx
import pytest
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m13_observability import AuditFilter
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.pagination import PageParams
from pydantic import SecretStr

from oaf_api.app import create_app
from oaf_api.m13_observability import audit as audit_module
from oaf_api.settings import Settings
from tests.dbsupport import Install
from tests.m13.harness import RealObservabilityHarness

# Every route this module serves, as the gateway mounts it, with the method each answers. The
# method belongs in the table: listed as paths alone, the two email-delivery mutations were covered
# by a GET that no route answers, so removing their operator check left the suite green.
TENANT_ROUTES: tuple[tuple[str, str, dict[str, Any] | None], ...] = (
    ("GET", "/v1/audit", None),
    ("GET", "/v1/audit/export", None),
    ("GET", "/v1/usage", None),
)
OPERATOR_ROUTES: tuple[tuple[str, str, dict[str, Any] | None], ...] = (
    ("GET", "/v1/operator/email-delivery", None),
    ("PUT", "/v1/operator/email-delivery", {"secret_id": "sec_" + "c" * 32}),
    ("POST", "/v1/operator/email-delivery/test", {"to": "nobody@example.test"}),
    ("GET", "/v1/operator/health", None),
    ("GET", "/v1/operator/audit", None),
    ("GET", "/v1/operator/telemetry", None),
    ("PUT", "/v1/operator/telemetry", {"enabled": False}),
)
ALL_ROUTES = TENANT_ROUTES + OPERATOR_ROUTES


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealObservabilityHarness]:
    h = RealObservabilityHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


class _Served:
    """``create_app``, which serves M13's routes itself, and a client that talks to it."""

    def __init__(self, harness: RealObservabilityHarness) -> None:
        self._harness = harness
        url = harness.install.url("oaf_app", harness.database)
        self.app = create_app(
            Settings(env="dev", database_url=SecretStr(url)),
            tenancy=harness.m01.tenancy,
            forwards=False,
        )

    async def __aenter__(self) -> "_Served":
        self._transport = httpx.ASGITransport(app=self.app)
        self._client = httpx.AsyncClient(transport=self._transport, base_url="http://api.test")
        return self

    async def __aexit__(self, *_: object) -> None:
        await self._client.aclose()
        await self.app.state.gateway.identity.resolver._engine.dispose()

    async def get(
        self, path: str, *, ctx: TenantContext | None = None, **params: Any
    ) -> httpx.Response:
        return await self._client.get(path, headers=self._auth(ctx), params=params)

    async def call(
        self,
        method: str,
        path: str,
        *,
        ctx: TenantContext | None = None,
        body: dict[str, Any] | None = None,
    ) -> httpx.Response:
        """Any method, so a route table can name the method each route really answers."""
        return await self._client.request(method, path, headers=self._auth(ctx), json=body)

    def _auth(self, ctx: TenantContext | None) -> Mapping[str, str]:
        if ctx is None:
            return {}
        return {"Authorization": f"Bearer {self._bearers[ctx.tenant_id]}"}

    _bearers: dict[str, str] = {}

    async def bearer_for(self, tenant: str, role: str) -> TenantContext:
        """A session of ``role`` in ``tenant``, with its bearer kept for the client."""
        email = f"{role}-{tenant}@example.test"
        await self._harness.m01.member(email, tenant, role)  # type: ignore[arg-type]
        # A planted session rather than a login: since oaf-api#128 a login is audited, and this
        # stream is what these tests assert over. Setup is not a change under test.
        m01 = self._harness.m01
        value = m01._seed("session", m01.tenant(tenant), m01._user_uuid(email))
        ctx = await m01.resolve_bearer(value)
        self._bearers[ctx.tenant_id] = value.get_secret_value()
        self._harness.remember(ctx, tenant)
        return ctx

    async def raw(
        self, method: str, path: str, bearer: str, body: dict[str, Any] | None = None
    ) -> httpx.Response:
        """A request under a bearer this object did not mint, for kinds ``bearer_for`` cannot."""
        headers = {"Authorization": f"Bearer {bearer}"}
        return await self._client.request(method, path, headers=headers, json=body)

    async def other_kind(self, tenant: str, kind: str, minted_by: str = "admin") -> str:
        """A live credential of ``kind`` in ``tenant``, planted in M1's table, with the subject the
        resolver requires of it: a run id for a run, the minting user for a delegation (M01's
        source table). Without one the resolver answers 401 and the route is never reached."""
        m01 = self._harness.m01
        subject: uuid.UUID | None = None
        if kind == "run":
            subject = uuid.uuid4()
        elif kind == "delegation":
            subject = m01._user_uuid(f"{minted_by}-{tenant}@example.test")
            assert subject is not None, minted_by
        value = m01._seed(kind, m01.tenant(tenant), subject)
        return value.get_secret_value()

    async def api_key_for(self, ctx: TenantContext, role: str = "admin") -> str:
        m01 = self._harness.m01
        _, value = await m01.create_api_key(ctx, role, m01.now() + timedelta(days=1))  # type: ignore[arg-type]
        return value.get_secret_value()


def _code(reply: httpx.Response) -> str | None:
    body: dict[str, Any] = reply.json()
    code = body.get("error", {}).get("code")
    return str(code) if code is not None else None


async def _record(harness: RealObservabilityHarness, ctx: TenantContext, action: str) -> None:
    await harness.audit.record_audit(
        ctx,
        AuditEntry(
            tenant_id=ctx.tenant_id,
            actor=ctx.actor,
            source=ctx.source,
            action=action,
            target_kind="agent",
            target_id="agt_" + "b" * 32,
            before=None,
            after=None,
            at=harness.m01.now(),
            request_id=ctx.request_id,
        ),
    )


# --- the gate ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "path", "body"), ALL_ROUTES, ids=[f"{m}:{p}" for m, p, _ in ALL_ROUTES]
)
async def test_no_route_answers_without_a_credential(
    harness: RealObservabilityHarness, method: str, path: str, body: dict[str, Any] | None
) -> None:
    """Mounted through the gateway, so the gate is on every one of them, by the method each one
    really answers. A route added with include_router instead would answer this request."""
    async with await _Served(harness).__aenter__() as served:
        reply = await served.call(method, path, body=body)
        assert (reply.status_code, _code(reply)) == (401, "auth.unauthenticated")


# --- the tenant's audit stream -------------------------------------------------------------------


async def test_list_audit_entries_returns_this_tenants_rows_and_refuses_a_viewer(
    harness: RealObservabilityHarness,
) -> None:
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        await _record(harness, admin, "agent.updated")
        await _record(harness, admin, "agent.deleted")

        reply = await served.get("/v1/audit", ctx=admin)
        assert reply.status_code == 200, reply.text
        actions = [item["entry"]["action"] for item in reply.json()["items"]]
        assert actions == ["agent.deleted", "agent.updated"]  # newest first

        # A viewer holds no audit.read: the stream is refused, not trimmed.
        viewer = await served.bearer_for("b", "viewer")
        refused = await served.get("/v1/audit", ctx=viewer)
        assert refused.status_code == 403, refused.text


async def test_the_audit_page_carries_a_cursor_and_the_filter_narrows_it(
    harness: RealObservabilityHarness,
) -> None:
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        for action in ("agent.updated", "agent.deleted", "agent.created"):
            await _record(harness, admin, action)

        first = await served.get("/v1/audit", ctx=admin, limit=2)
        assert len(first.json()["items"]) == 2
        assert first.json()["next_cursor"]

        second = await served.get(
            "/v1/audit", ctx=admin, limit=2, cursor=first.json()["next_cursor"]
        )
        assert len(second.json()["items"]) == 1

        narrowed = await served.get("/v1/audit", ctx=admin, action="agent.created")
        assert [i["entry"]["action"] for i in narrowed.json()["items"]] == ["agent.created"]


async def test_a_backwards_range_is_refused(harness: RealObservabilityHarness) -> None:
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        reply = await served.get(
            "/v1/audit",
            ctx=admin,
            **{"from": "2026-11-02T00:00:00Z", "to": "2026-11-01T00:00:00Z"},
        )
        assert (reply.status_code, _code(reply)) == (400, "audit.bad_range")


# --- the export ----------------------------------------------------------------------------------


async def test_the_export_serves_a_file_in_both_formats_and_names_no_tenant(
    harness: RealObservabilityHarness,
) -> None:
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        await _record(harness, admin, "agent.updated")

        lines = await served.get("/v1/audit/export", ctx=admin, format="jsonl")
        assert lines.status_code == 200, lines.text
        assert lines.headers["content-type"].startswith("application/x-ndjson")
        assert "attachment" in lines.headers["content-disposition"]
        rows = [json.loads(line) for line in lines.text.splitlines()]
        assert [r["action"] for r in rows] == ["agent.updated"]
        # The tenant id is not a column, and not anywhere in the file either.
        assert "tenant_id" not in rows[0]
        assert admin.tenant_id not in lines.text

        table = await served.get("/v1/audit/export", ctx=admin, format="csv")
        assert table.headers["content-type"].startswith("text/csv")
        parsed = list(csv.DictReader(io.StringIO(table.text)))
        assert [r["action"] for r in parsed] == ["agent.updated"]
        assert "tenant_id" not in (parsed[0].keys())
        assert admin.tenant_id not in table.text


async def test_an_unknown_export_format_is_refused(harness: RealObservabilityHarness) -> None:
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        reply = await served.get("/v1/audit/export", ctx=admin, format="pdf")
        assert reply.status_code == 422, reply.text


# --- usage ---------------------------------------------------------------------------------------


def _provider(harness: RealObservabilityHarness, ctx: TenantContext) -> uuid.UUID:
    """One keyless provider row in ``ctx``'s tenant, planted in M4's own table."""
    row = harness.su.execute(
        "INSERT INTO m04_providers.providers (tenant_id, kind, protocol, name, created_by) "
        "VALUES (%s, 'ollama', 'openai_chat', 'probe', 'planted') RETURNING id",
        (to_uuid(ctx.tenant_id, "ten"),),
    ).fetchone()
    assert row is not None
    return uuid.UUID(str(row[0]))


def _broker_call(
    harness: RealObservabilityHarness,
    ctx: TenantContext,
    provider: uuid.UUID,
    *,
    version_ref: str,
    input_tokens: int,
) -> None:
    """One call a box made, as M4 stores it: the trusted ``version_ref`` from M1's grant, and the
    box's own ``label_agent_version`` deliberately the same lie on every row, so a grouping that
    followed the label would collapse them."""
    harness.su.execute(
        "INSERT INTO m04_providers.usage_records (tenant_id, source, call_id, run_id, version_ref, "
        "provider_id, requested_model, answered_model, input_tokens, output_tokens, "
        "cached_tokens, latency_ms, status, label_agent_version, at) "
        "VALUES (%s, 'broker', %s, %s, %s, %s, 'm', 'm', %s, 0, 0, 1, 'ok', 'lied', now())",
        (
            to_uuid(ctx.tenant_id, "ten"),
            new_id("call"),
            uuid.uuid4(),
            version_ref,
            provider,
            input_tokens,
        ),
    )


def _key_test(harness: RealObservabilityHarness, ctx: TenantContext, provider: uuid.UUID) -> None:
    """A platform-side key test as M4 records one: real usage with no call, run or version."""
    harness.su.execute(
        "INSERT INTO m04_providers.usage_records (tenant_id, source, provider_id, latency_ms, "
        "status, at) VALUES (%s, 'platform', %s, 0, 'ok', now())",
        (to_uuid(ctx.tenant_id, "ten"), provider),
    )


async def test_get_usage_groups_by_the_trusted_version_and_carries_every_counted_field(
    harness: RealObservabilityHarness,
) -> None:
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        provider = _provider(harness, admin)
        first, second = new_id("wfv"), new_id("wfv")
        _broker_call(harness, admin, provider, version_ref=first, input_tokens=8)
        _broker_call(harness, admin, provider, version_ref=first, input_tokens=7)
        _broker_call(harness, admin, provider, version_ref=second, input_tokens=5)

        reply = await served.get("/v1/usage", ctx=admin, group_by="workflow")
        assert reply.status_code == 200, reply.text
        rows = {row["key"]: row for row in reply.json()["items"]}
        assert set(rows) == {first, second}
        assert (rows[first]["calls"], rows[first]["input_tokens"]) == (2, 15)
        # Every field the contract names is on the row, including the two that say "unknown".
        assert set(rows[first]) == {
            "key",
            "calls",
            "input_tokens",
            "output_tokens",
            "cached_tokens",
            "unknown_usage_calls",
            "estimated_spend",
        }


async def test_a_by_provider_page_keeps_the_call_that_belongs_to_no_workflow(
    harness: RealObservabilityHarness,
) -> None:
    """The decision this module makes: a key test is real usage with no version, so it is left out
    of a by-workflow table and still counted under its provider."""
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        provider = _provider(harness, admin)
        _key_test(harness, admin, provider)
        _broker_call(harness, admin, provider, version_ref=new_id("wfv"), input_tokens=4)

        by_workflow = await served.get("/v1/usage", ctx=admin, group_by="workflow")
        by_provider = await served.get("/v1/usage", ctx=admin, group_by="provider")
        assert None not in {r["key"] for r in by_workflow.json()["items"]}
        workflow_calls = sum(r["calls"] for r in by_workflow.json()["items"])
        provider_calls = sum(r["calls"] for r in by_provider.json()["items"])
        assert (workflow_calls, provider_calls) == (1, 2)


async def test_an_unknown_grouping_is_refused(harness: RealObservabilityHarness) -> None:
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        reply = await served.get("/v1/usage", ctx=admin, group_by="sideways")
        assert reply.status_code == 422, reply.text


async def test_usage_is_refused_without_usage_read(harness: RealObservabilityHarness) -> None:
    async with await _Served(harness).__aenter__() as served:
        viewer = await served.bearer_for("a", "viewer")
        reply = await served.get("/v1/usage", ctx=viewer)
        assert reply.status_code == 403, reply.text


# --- the operator's pages ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "path", "body"), OPERATOR_ROUTES, ids=[f"{m}:{p}" for m, p, _ in OPERATOR_ROUTES]
)
async def test_an_operator_route_refuses_a_tenant_owner(
    harness: RealObservabilityHarness, method: str, path: str, body: dict[str, Any] | None
) -> None:
    """Refused, never handed a smaller report. All five, by their own methods.

    The code asserted is exactly ``auth.operator_required``. Accepting ``auth.forbidden`` as well
    would let a regression that reported a failure to run the operator check as a generic refusal
    pass, and telling a refusal apart from a fault is the thing the installation-audit route was
    just fixed to do.
    """
    async with await _Served(harness).__aenter__() as served:
        owner = await served.bearer_for("a", "owner")
        reply = await served.call(method, path, ctx=owner, body=body)
        assert (reply.status_code, _code(reply)) == (403, "auth.operator_required"), reply.text


# --- the credential kind (section 3's last column) -----------------------------------------------

REFUSED_TENANT_KINDS = ("delegation", "run", "job")


@pytest.mark.parametrize("kind", REFUSED_TENANT_KINDS)
@pytest.mark.parametrize(
    ("method", "path", "body"), TENANT_ROUTES, ids=[f"{m}:{p}" for m, p, _ in TENANT_ROUTES]
)
async def test_a_tenant_route_refuses_a_kind_section_3_does_not_admit(
    harness: RealObservabilityHarness,
    kind: str,
    method: str,
    path: str,
    body: dict[str, Any] | None,
) -> None:
    """``session`` and ``api_key`` only. A delegation reached the service and answered 503 before
    this check existed, and would have read the whole stream once its access path landed."""
    async with await _Served(harness).__aenter__() as served:
        await served.bearer_for("a", "admin")  # the tenant exists, with an admin in it
        bearer = await served.other_kind("a", kind)
        reply = await served.raw(method, path, bearer, body)
        assert (reply.status_code, _code(reply)) == (
            403,
            "auth.credential_kind_not_accepted",
        ), reply.text


@pytest.mark.parametrize("kind", ("api_key", *REFUSED_TENANT_KINDS))
@pytest.mark.parametrize(
    ("method", "path", "body"), OPERATOR_ROUTES, ids=[f"{m}:{p}" for m, p, _ in OPERATOR_ROUTES]
)
async def test_an_operator_route_refuses_every_kind_but_a_session(
    harness: RealObservabilityHarness,
    kind: str,
    method: str,
    path: str,
    body: dict[str, Any] | None,
) -> None:
    """``session`` (operator) only. Refused for the kind, not for not being the operator: the code
    names the fault the caller can fix."""
    async with await _Served(harness).__aenter__() as served:
        owner = await served.bearer_for("a", "owner")
        if kind == "api_key":
            bearer = await served.api_key_for(owner, "owner")
        else:
            bearer = await served.other_kind("a", kind, minted_by="owner")
        reply = await served.raw(method, path, bearer, body)
        assert (reply.status_code, _code(reply)) == (
            403,
            "auth.credential_kind_not_accepted",
        ), reply.text


@pytest.mark.parametrize(
    ("method", "path", "body"), TENANT_ROUTES, ids=[f"{m}:{p}" for m, p, _ in TENANT_ROUTES]
)
async def test_an_admin_api_key_is_still_admitted(
    harness: RealObservabilityHarness, method: str, path: str, body: dict[str, Any] | None
) -> None:
    """The positive control for the kind check: an admitted kind still reads. The admin session
    is covered by every other test in this file."""
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        await _record(harness, admin, "agent.updated")
        key = await served.api_key_for(admin)
        reply = await served.raw(method, path, key, body)
        assert reply.status_code == 200, reply.text


# --- the public record carries no tenant id ------------------------------------------------------


async def test_the_audit_list_names_no_tenant_anywhere(harness: RealObservabilityHarness) -> None:
    """Section 3: the public ``AuditRecord`` is every entry field except ``tenant_id``. Checked on
    the raw body, not on a parsed field, so a tenant id nested anywhere in the page is caught."""
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        await _record(harness, admin, "agent.updated")
        reply = await served.get("/v1/audit", ctx=admin)
        assert reply.status_code == 200, reply.text
        items = reply.json()["items"]
        # The page is not empty, so the absence below is about the record and not about no rows.
        assert [i["entry"]["action"] for i in items] == ["agent.updated"]
        assert "tenant_id" not in reply.text
        assert admin.tenant_id not in reply.text
        assert str(to_uuid(admin.tenant_id, "ten")) not in reply.text


# --- export: viewers and builders, streaming, the cap --------------------------------------------


@pytest.mark.parametrize("role", ["viewer", "builder"])
async def test_the_export_refuses_a_viewer_and_a_builder(
    harness: RealObservabilityHarness, role: str
) -> None:
    """``audit.export`` is admin and up. Refused before any byte of the file is sent."""
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        await _record(harness, admin, "agent.updated")
        member = await served.bearer_for("b", role)
        await _record(harness, member, "agent.updated")
        reply = await served.get("/v1/audit/export", ctx=member)
        assert (reply.status_code, _code(reply)) == (403, "auth.forbidden"), reply.text


async def test_the_export_reads_a_page_at_a_time_as_it_is_consumed(
    harness: RealObservabilityHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first chunk is handed over after **one** page read, not after the whole selection:
    nothing holds the export whole. Counted on the reader every page goes through."""
    monkeypatch.setattr(audit_module, "_EXPORT_PAGE", 2)
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        for n in range(5):
            await _record(harness, admin, f"agent.step{n}")

        reads: list[int] = []
        original = harness.audit._page

        async def counted(*args: Any, **kwargs: Any) -> Any:
            page = await original(*args, **kwargs)
            reads.append(len(page.items))
            return page

        monkeypatch.setattr(harness.audit, "_page", counted)
        pages = await harness.audit.open_export(admin, AuditFilter())
        assert reads == []  # opening it counted, and read no page
        first = await anext(pages)
        assert (len(first), reads) == (2, [2])
        rest = [page async for page in pages]
        assert reads == [2, 2, 1]
        assert [r.entry.action for r in first + [r for p in rest for r in p]] == [
            f"agent.step{n}" for n in (4, 3, 2, 1, 0)
        ]


async def test_a_paged_export_is_one_whole_file_in_both_formats(
    harness: RealObservabilityHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Five rows over pages of two: every row once, newest first, and one CSV header."""
    monkeypatch.setattr(audit_module, "_EXPORT_PAGE", 2)
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        for n in range(5):
            await _record(harness, admin, f"agent.step{n}")
        expected = [f"agent.step{n}" for n in (4, 3, 2, 1, 0)]

        lines = await served.get("/v1/audit/export", ctx=admin, format="jsonl")
        assert lines.status_code == 200, lines.text
        assert [json.loads(line)["action"] for line in lines.text.splitlines()] == expected

        table = await served.get("/v1/audit/export", ctx=admin, format="csv")
        assert table.status_code == 200, table.text
        assert table.text.count("id,at,action") == 1
        assert [r["action"] for r in csv.DictReader(io.StringIO(table.text))] == expected


async def test_an_export_over_the_cap_is_refused_before_it_starts(
    harness: RealObservabilityHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(audit_module, "EXPORT_MAX_ROWS", 3)
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        for n in range(3):
            await _record(harness, admin, f"agent.step{n}")

        at_cap = await served.get("/v1/audit/export", ctx=admin)
        assert at_cap.status_code == 200, at_cap.text
        assert len(at_cap.text.splitlines()) == 3

        await _record(harness, admin, "agent.step3")
        for format in ("jsonl", "csv"):
            over = await served.get("/v1/audit/export", ctx=admin, format=format)
            assert (over.status_code, _code(over)) == (400, "request.validation"), over.text
            assert over.json()["error"]["details"] == {"field": "export", "max_rows": 3}

        # The filter narrows the selection back under the cap, which is the caller's way out.
        narrowed = await served.get("/v1/audit/export", ctx=admin, action="agent.step3")
        assert narrowed.status_code == 200, narrowed.text


async def test_rows_arriving_mid_stream_past_the_cap_fail_the_stream(
    harness: RealObservabilityHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Counted at three, then a fourth row lands before the first page is read: the stream fails
    rather than ending as a short file that reads as complete."""
    monkeypatch.setattr(audit_module, "EXPORT_MAX_ROWS", 3)
    monkeypatch.setattr(audit_module, "_EXPORT_PAGE", 2)
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        for n in range(3):
            await _record(harness, admin, f"agent.step{n}")
        pages = await harness.audit.open_export(admin, AuditFilter())
        await _record(harness, admin, "agent.step3")
        with pytest.raises(audit_module.ExportOverCap):
            async for _ in pages:
                pass


# --- the installation stream's operator check ----------------------------------------------------


class _OperatorWithoutRecentSecondFactor:
    """M1's check for a caller who **is** the operator but has not just used a second factor: it
    answers only a call that does not demand one. Records what it was asked.

    The refusal is the one the real check gives for that caller -- ``auth.step_up_required``, 401
    (``m01_identity.common.STATUS``), corrected in oaf-api#225. It raised
    ``auth.operator_required`` 403 before, which the real check reserves for a session that is not
    the operator at all: a stand-in that answers a code the thing it stands in for cannot answer is
    how a route's test stops being evidence about the route.
    """

    def __init__(self) -> None:
        self.asked: list[bool] = []

    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None:
        self.asked.append(recent_second_factor)
        if recent_second_factor:
            raise ApiError("auth.step_up_required", status=401)


async def test_the_installation_stream_demands_the_operator_check_with_a_second_factor(
    harness: RealObservabilityHarness,
) -> None:
    """A real operator row, so the A73 definer alone would serve this caller (the control below),
    and a session with a password and no second factor. ``require_operator`` refuses it, with the
    code and status the real check gives that caller."""
    async with await _Served(harness).__aenter__() as served:
        operator_ctx = await harness.operator_context()
        # The control: the definer by itself answers this operator.
        page = await harness.audit.list_installation_audit(operator_ctx, PageParams())
        assert page.items is not None

        m01 = harness.m01
        row = harness.su.execute("SELECT user_id FROM m01_identity.operators").fetchone()
        assert row is not None
        # Enrolled, with no presentation recorded: an operator who has never enrolled is held to
        # enrolment by the first-admin gate (oaf-api#242) before this check is reached at all.
        harness.su.execute(
            "INSERT INTO m01_identity.two_factor (user_id, sealed_seed, "
            "installation_key_version, enrolled_at) VALUES (%s, %s, 1, now()) "
            "ON CONFLICT (user_id) DO UPDATE SET enrolled_at = now()",
            (row[0], b"\x00" * 32),
        )
        bearer = m01._seed("session", m01.tenant("a"), uuid.UUID(str(row[0])))
        check = _OperatorWithoutRecentSecondFactor()
        served.app.state.operator_check = check

        reply = await served.raw("GET", "/v1/operator/audit", bearer.get_secret_value())
        assert (reply.status_code, _code(reply)) == (401, "auth.step_up_required"), reply.text
        assert check.asked == [True]
