# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``/internal/m13/v1/...``: the two declared audit operations, over HTTP, against the real module.

The twin of ``tests/m03/test_internal.py``, and the two differences from it are the point of this
file rather than incidental:

* **``record_audit`` is tenant-scoped.** It declares six credential kinds, so a credential is
  forwarded, the context resolver runs, and the adapter binds the resolved context. M03's four
  operations were installation-scope and took none. So the refusals worth testing here are about
  the relationship between the **entry** and the **call**, which no type can state.
* **The caller sets differ per operation**, not per contract: ``orchestrator`` may
  ``record_audit`` and may **not** ``record_installation_audit``. That asymmetry is asserted
  directly, because a test that only tries a wholly foreign identity cannot tell a per-operation
  caller set from a per-contract one.

As in M03: no probe contract and no local Protocol — these tests import the declaration, and
``test_every_declared_operation_is_mounted`` walks ``declared_operations`` rather than listing
paths, so an operation added to the contract and not the implementation fails here. The production
``mount`` is what is exercised, not a parallel assembly.

Refusal codes are named in each test and come from three different places, which is why they are
not interchangeable: the adapter refuses a foreign caller (``auth.forbidden``) and a credential on
an installation-scope operation (``auth.credential_kind_not_accepted``); the module refuses an
entry that does not match its call (``audit.tenant_mismatch``, ``audit.context_mismatch``).
"""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import httpx2 as httpx
import pytest
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m13_observability import ObservabilityInternalV1
from oaf_kernel.internal.contract import contract_id, declared_operations
from oaf_kernel.internal.identity import AUTHORIZATION, IDEMPOTENCY_KEY, ON_BEHALF_OF, SOURCE
from oaf_kernel.telemetry import ALLOWED_ATTRIBUTES

from oaf_api.internal_app import build_internal_app, m01_context_resolver
from oaf_api.m13_observability import internal as m13_internal
from oaf_api.m13_observability.audit import SYSTEM_ACTOR_KIND
from oaf_api.m13_observability.notify import summary_text
from oaf_api.settings import Settings
from tests.m13.harness import RealObservabilityHarness

# Bare service identities (ADR 0020 point 3), which is what oaf.service_identities stores.
# record_audit admits {auth, orchestrator, runner, triggers}; record_installation_audit admits
# {auth, runner, triggers} — so orchestrator is the asymmetry and worker is foreign to both.
TOKENS = {
    "auth": "probe-auth-service-token-0123456789",
    "orchestrator": "probe-orch-service-token-0123456789",
    "worker": "probe-worker-service-token-0123456789",
    "runner": "probe-runner-service-token-0123456789",
}
IDENTITY = contract_id(ObservabilityInternalV1)
BASE = f"/internal/{IDENTITY.module}/v{IDENTITY.major}"


def _sha256(value: str) -> str:
    import hashlib

    return hashlib.sha256(value.encode()).hexdigest()


def _tenant_entry(ctx: TenantContext, **over: Any) -> dict[str, Any]:
    """An entry that matches its call, unless a test overrides exactly one field."""
    entry = AuditEntry(
        scope="tenant",
        tenant_id=ctx.tenant_id,
        actor=ctx.actor,
        source=ctx.source,
        action="identity.team.created",
        target_kind="team",
        target_id="tem_" + "a" * 32,
        before=None,
        after=None,
        at=datetime.now(UTC),
        request_id=ctx.request_id,
    ).model_copy(update=over)
    return entry.model_dump(mode="json")


def _installation_entry(actor: Actor, *, source: str = "ui") -> dict[str, Any]:
    return AuditEntry(
        scope="installation",
        tenant_id=None,
        actor=actor,
        source=source,  # type: ignore[arg-type]
        action="email_delivery.configured",
        target_kind="email_delivery",
        target_id="sec_" + "d" * 32,
        before=None,
        after=None,
        at=datetime.now(UTC),
        request_id="req_" + "e" * 32,
    ).model_dump(mode="json")


# Per operation, a registered service the contract's caller table does **not** admit. Typed out
# from that table rather than derived from the declaration under test: ``send_email`` is the one
# that admits ``worker``, which is why it is the one measured with ``auth``.
OUTSIDE_THE_CALLER_SET = {
    "record_audit": "worker",
    "record_installation_audit": "worker",
    "email_delivery_configured": "worker",
    "send_email": "auth",
    "send_untenanted_email": "worker",
    # Admits orchestrator, runner and triggers only: oaf-api and oaf-auth read the row in process.
    "telemetry_settings": "auth",
    # Admits orchestrator only (oaf-kernel#231): the runner holds runs too, and is refused.
    "notify_pending_action": "runner",
}


def _mail(template: str, to: str = "ana@example.test") -> dict[str, Any]:
    """One email operation's body. No tenant in it: the callee derives that from the credential."""
    return {"template": template, "to": to, "language": "en", "params": {}}


class Listener:
    """The real internal app with M13 mounted by the production ``mount``."""

    def __init__(self, harness: RealObservabilityHarness) -> None:
        self.harness = harness
        self.app = build_internal_app(
            Settings(database_url=None, database_password_file=None, env="dev"),
            engine=harness.engine,
            context_resolver=m01_context_resolver(harness.m01.http_resolver),
            # These tests drive the listener's routing; the resolver's polls are not under
            # test and a background reader would only add noise to the harness's database.
            cache_refresh_for=None,
        )
        m13_internal.mount(
            self.app.state.internal,
            audit=harness.audit,
            email=harness.email,
            telemetry=harness.telemetry,
            notifications=harness.notifications,
        )

    async def call(
        self,
        operation: str,
        entry: dict[str, Any] | None,
        *,
        service: str = "auth",
        key: str | None = None,
        behalf: TenantContext | None = None,
        source: str | None = None,
    ) -> httpx.Response:
        """An audit operation, whose body is always one entry."""
        return await self.post(
            operation,
            {} if entry is None else {"entry": entry},
            service=service,
            key=key,
            behalf=behalf,
            source=source,
        )

    async def post(
        self,
        operation: str,
        body: dict[str, Any],
        *,
        service: str = "auth",
        key: str | None = None,
        behalf: TenantContext | None = None,
        source: str | None = None,
    ) -> httpx.Response:
        headers = {AUTHORIZATION: f"Service {TOKENS[service]}"}
        headers[IDEMPOTENCY_KEY] = key if key is not None else uuid.uuid4().hex
        if behalf is not None:
            hashed = behalf.credential_hash.get_secret_value()
            headers[ON_BEHALF_OF] = f"{hashed};{behalf.tenant_id}"
            headers[SOURCE] = source or behalf.source
        else:
            headers[SOURCE] = source or "system"
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app), base_url="http://internal.test"
        ) as client:
            return await client.post(f"{BASE}/{operation}", json=body, headers=headers)


def _code(response: httpx.Response) -> str:
    body = response.json()
    return str(body.get("error", {}).get("code", body))


@pytest.fixture
async def listener(harness: RealObservabilityHarness) -> AsyncIterator[Listener]:
    for service, token in TOKENS.items():
        harness.su.execute(
            "INSERT INTO oaf.service_identities (service, token_hash) VALUES (%s, %s)",
            (service, _sha256(token)),
        )
    yield Listener(harness)


async def test_every_declared_operation_is_mounted(listener: Listener) -> None:
    """Walk the contract rather than listing the paths.

    **Measured: two different mechanisms protect this, and the stronger one is not the assertion
    below.** Removing an operation from the implementation makes this test fail during ``mount``,
    before any request, with ``TypeError: ObservabilityInternal does not implement
    record_installation_audit`` — the kernel checks the implementation against the Protocol as it
    mounts it, and the message names the operation. The 404 assertion catches the other direction:
    an operation that is mounted but whose path the declaration does not reach. Both are wanted, and
    this docstring says which is which because the earlier version credited the 404 with the work
    the mount actually does.
    """
    for operation in declared_operations(ObservabilityInternalV1):
        response = await listener.call(operation.name, None)
        assert response.status_code != 404, f"{operation.name} is declared and not mounted"


async def test_an_entry_matching_its_call_is_stored_once(
    listener: Listener, harness: RealObservabilityHarness
) -> None:
    ctx = await harness.context("a", "session", "admin")
    response = await listener.call("record_audit", _tenant_entry(ctx), behalf=ctx)
    assert response.status_code == 200, response.text
    stored = harness.entries("a")
    assert [e.action for e in stored] == ["identity.team.created"]
    assert stored[0].tenant_id == ctx.tenant_id


async def test_an_entry_naming_another_tenant_is_refused_and_writes_nothing(
    listener: Listener, harness: RealObservabilityHarness
) -> None:
    """``audit.tenant_mismatch``, measured against a world where the same call has succeeded.

    Asserting "no row was written" on its own would pass simply because the table is empty, so one
    good entry is stored first and the count is what must not move.
    """
    ctx = await harness.context("a", "session", "admin")
    other = await harness.context("b", "session", "admin")
    assert (await listener.call("record_audit", _tenant_entry(ctx), behalf=ctx)).status_code == 200
    before = len(harness.entries("a"))

    refused = await listener.call(
        "record_audit", _tenant_entry(ctx, tenant_id=other.tenant_id), behalf=ctx
    )
    assert refused.status_code == 400, refused.text
    assert _code(refused) == "audit.tenant_mismatch"
    assert len(harness.entries("a")) == before
    assert harness.entries("b") == []


async def test_an_entry_whose_actor_or_source_is_not_the_calls_is_refused(
    listener: Listener, harness: RealObservabilityHarness
) -> None:
    """Ruling R5, with the two halves asserted separately.

    One assertion over "actor or source differs" would pass while only one of them was checked,
    which is the half a caller could then forge.
    """
    ctx = await harness.context("a", "session", "admin")
    impostor = ctx.actor.model_copy(update={"id": str(uuid.uuid4())})

    wrong_actor = await listener.call(
        "record_audit", _tenant_entry(ctx, actor=impostor), behalf=ctx
    )
    assert wrong_actor.status_code == 400, wrong_actor.text
    assert _code(wrong_actor) == "audit.context_mismatch"

    # The call forwards the context's own source; the entry names a different one.
    other_source = "api_key" if ctx.source != "api_key" else "ui"
    wrong_source = await listener.call(
        "record_audit", _tenant_entry(ctx, source=other_source), behalf=ctx
    )
    assert wrong_source.status_code == 400, wrong_source.text
    assert _code(wrong_source) == "audit.context_mismatch"

    assert harness.entries("a") == []


async def test_the_caller_set_is_per_operation_not_per_contract(
    listener: Listener, harness: RealObservabilityHarness
) -> None:
    """``orchestrator`` may record a tenant entry and may not record an installation one.

    This is the test that distinguishes an enforced per-operation caller set from a per-contract
    one: a wholly foreign identity refused on both would prove neither.
    """
    ctx = await harness.context("a", "session", "admin")

    allowed = await listener.call(
        "record_audit", _tenant_entry(ctx), behalf=ctx, service="orchestrator"
    )
    assert allowed.status_code == 200, allowed.text

    refused = await listener.call(
        "record_installation_audit",
        _installation_entry(Actor(kind="system", id="sweeper")),
        service="orchestrator",
    )
    assert refused.status_code == 403, refused.text
    assert _code(refused) == "auth.forbidden"


async def test_a_service_outside_an_operations_caller_set_is_refused_on_every_operation(
    listener: Listener, harness: RealObservabilityHarness
) -> None:
    """Every declared operation, called by a **registered** service its own declaration excludes.

    ``worker`` stood in for "outside" while both operations were audit ones. The 2026-11-02 email
    split made the caller sets differ per operation — ``send_email`` admits ``worker`` and
    ``send_untenanted_email`` admits only ``auth`` — so one service can no longer be outside all of
    them, and the outsider is chosen per operation from the declaration. The token is a registered
    identity either way, which is what keeps this about the allow-list rather than about an unknown
    token, and the assertion that a choice exists is what stops a declaration admitting everybody
    from making this test vacuous.
    """
    ctx = await harness.context("a", "session", "admin")
    bodies: dict[str, dict[str, Any]] = {
        "record_audit": {"entry": _tenant_entry(ctx)},
        "record_installation_audit": {
            "entry": _installation_entry(Actor(kind="system", id="sweeper"))
        },
        "email_delivery_configured": {},
        "send_email": _mail("invitation"),
        "send_untenanted_email": _mail("verify_email"),
        "telemetry_settings": {},
        "notify_pending_action": {
            "pending_action_id": f"pact_{1:032x}",
            "recipients": [ctx.actor.id],
            "summary_key": "pending_action.notify.form",
        },
    }
    operations = declared_operations(ObservabilityInternalV1)
    assert set(bodies) == {op.name for op in operations}
    assert set(OUTSIDE_THE_CALLER_SET) == set(bodies)

    for op in operations:
        service = OUTSIDE_THE_CALLER_SET[op.name]
        # The expectation, and the reason the service is named in this file rather than picked from
        # the declaration: a test that chose any service the declaration happened to exclude would
        # quietly pick a different one if a caller set grew, and pass. This fails instead.
        assert service not in op.spec.callers, (
            f"{op.name} now admits {service}: the caller set grew, which is the change this test "
            "exists to notice"
        )
        response = await listener.post(op.name, bodies[op.name], service=service)
        assert response.status_code == 403, f"{op.name} as {service}: {response.text}"
        assert _code(response) == "auth.forbidden", op.name

    assert harness.entries("a") == []
    assert harness.installation_entries() == []
    assert harness.outbox() == []


async def test_an_installation_entry_is_attributed_to_the_system_not_to_whoever_it_names(
    listener: Listener, harness: RealObservabilityHarness
) -> None:
    """The operation takes no credential, so a caller may not present an actor.

    The entry names a **user**, which is the false attribution this override exists to prevent. Both
    halves are checked: the source becomes ``system`` and the actor's kind becomes ``system`` while
    its id is kept, because the id names which job wrote the row.
    """
    named = Actor(kind="user", id=str(uuid.uuid4()))
    response = await listener.call(
        "record_installation_audit", _installation_entry(named, source="ui")
    )
    assert response.status_code == 200, response.text

    stored = harness.installation_entries()
    assert len(stored) == 1
    assert stored[0].source == "system"
    assert stored[0].actor.kind == SYSTEM_ACTOR_KIND
    assert stored[0].actor.id == named.id


async def test_a_forwarded_credential_is_refused_on_the_installation_operation(
    listener: Listener, harness: RealObservabilityHarness
) -> None:
    """``kinds=None`` means the operation takes no credential (ADR 0020 point 4)."""
    ctx = await harness.context("a", "session", "admin")
    response = await listener.call(
        "record_installation_audit",
        _installation_entry(Actor(kind="system", id="sweeper")),
        behalf=ctx,
    )
    assert response.status_code == 403, response.text
    assert _code(response) == "auth.credential_kind_not_accepted"
    assert harness.installation_entries() == []


async def test_record_audit_without_a_forwarded_credential_is_refused(
    listener: Listener, harness: RealObservabilityHarness
) -> None:
    """The mirror of the test above: a tenant-scoped operation requires the credential it declares,
    so the pair establishes that the scope is enforced in both directions rather than ignored."""
    ctx = await harness.context("a", "session", "admin")
    response = await listener.call("record_audit", _tenant_entry(ctx))
    assert response.status_code == 403, response.text
    assert _code(response) == "auth.credential_kind_not_accepted"
    assert harness.entries("a") == []


async def test_a_retried_call_records_one_entry_on_each_operation(
    listener: Listener, harness: RealObservabilityHarness
) -> None:
    """Both operations are declared mutating, so both are deduplicated by the adapter.

    The row count is the **only** discriminator available here, and that is worth saying: the
    declared response model is empty (``Recorded``), so comparing the two response bodies proves
    nothing on these two operations. Nor would a non-empty body prove it in general — a
    deterministic re-run returns the same bytes as a replay — so the row count is what carries the
    claim, not the response. A 200 on the second call is also what a re-run returns.
    """
    ctx = await harness.context("a", "session", "admin")
    entry = _tenant_entry(ctx)
    key = uuid.uuid4().hex
    assert (await listener.call("record_audit", entry, behalf=ctx, key=key)).status_code == 200
    assert (await listener.call("record_audit", entry, behalf=ctx, key=key)).status_code == 200
    assert len(harness.entries("a")) == 1

    installation = _installation_entry(Actor(kind="system", id="sweeper"))
    key = uuid.uuid4().hex
    assert (
        await listener.call("record_installation_audit", installation, key=key)
    ).status_code == 200
    assert (
        await listener.call("record_installation_audit", installation, key=key)
    ).status_code == 200
    assert len(harness.installation_entries()) == 1


async def test_an_entry_whose_scope_contradicts_the_operation_is_refused_both_ways(
    listener: Listener, harness: RealObservabilityHarness
) -> None:
    """Regression. Measured before the guard existed: a ``scope="tenant"`` entry carrying a tenant
    id, sent to ``record_installation_audit`` with no credential, was answered **200** and landed in
    the **operator** stream with its tenant silently dropped — 1 installation row, 0 tenant rows.

    Both directions are asserted. The installation-to-``record_audit`` direction was already closed
    by the tenant match rather than by a scope check, so asserting it holds the pair closed for the
    right reason instead of by a coincidence a later change could remove.

    ``request.validation`` and not an ``audit.*`` code: ``record_installation_audit`` declares
    ``errors=()``, so a domain refusal from it would be undeclared.
    """
    ctx = await harness.context("a", "session", "admin")

    tenant_entry_to_installation = await listener.call(
        "record_installation_audit", _tenant_entry(ctx)
    )
    assert tenant_entry_to_installation.status_code == 400, tenant_entry_to_installation.text
    assert _code(tenant_entry_to_installation) == "request.validation"
    assert harness.installation_entries() == [], "a tenant entry reached the operator stream"

    installation_entry_to_record_audit = await listener.call(
        "record_audit", _installation_entry(ctx.actor, source=ctx.source), behalf=ctx
    )
    assert installation_entry_to_record_audit.status_code == 400, (
        installation_entry_to_record_audit.text
    )
    assert _code(installation_entry_to_record_audit) == "request.validation"
    assert harness.entries("a") == []


# --------------------------------------------------------------- the three email operations


async def test_email_delivery_configured_answers_and_refuses_a_forwarded_credential(
    listener: Listener, harness: RealObservabilityHarness
) -> None:
    """It declares no credential kind, so a call that forwards one is refused before the handler.

    The question it answers is about the **installation's** settings, which is why it takes no
    tenant: its callers hold a credential on their own request and must not forward it here.
    """
    await harness.configure_email(True)

    answered = await listener.post("email_delivery_configured", {}, service="auth")
    assert answered.status_code == 200, answered.text
    assert answered.json() == {"configured": True}

    ctx = await harness.context("a", "session", "admin")
    refused = await listener.post("email_delivery_configured", {}, service="auth", behalf=ctx)
    assert refused.status_code == 403
    assert _code(refused) == "auth.credential_kind_not_accepted"


async def test_the_untenanted_sender_queues_with_no_credential_and_refuses_one(
    listener: Listener, harness: RealObservabilityHarness
) -> None:
    """``oaf-auth``'s verification and self-service reset mail, and the refusal that is the whole
    reason it is a separate operation.

    The queued message records which sender it came from and no tenant, because none reached the
    callee: ADR 0020 point 4 forwards the credential hash and the tenant as one pair.
    """
    await harness.configure_email(True)

    queued = await listener.post("send_untenanted_email", _mail("verify_email"), service="auth")
    assert queued.status_code == 200, queued.text
    answer = queued.json()
    assert answer["status"] == "queued"
    # The id of the queued row, so a caller can later ask whether it was delivered.
    assert set(answer) == {"status", "email_id"} and answer["email_id"].startswith("eml_")
    assert [(m.sender, m.tenant_id) for m in harness.outbox()] == [("send_untenanted_email", None)]
    # The row, and not only the recording wrapper's note of what it was handed: without this the
    # whole test would pass against a sender that answered "queued" and wrote nothing.
    assert [r["to_address"] for r in await harness.queued_email_rows()] == ["ana@example.test"]

    ctx = await harness.context("a", "session", "admin")
    refused = await listener.post(
        "send_untenanted_email", _mail("password_reset"), service="auth", behalf=ctx
    )
    assert refused.status_code == 403
    assert _code(refused) == "auth.credential_kind_not_accepted"
    assert len(harness.outbox()) == 1, "the refused call queued a message anyway"


async def test_the_tenanted_sender_needs_a_credential_and_records_its_tenant(
    listener: Listener, harness: RealObservabilityHarness
) -> None:
    """The other half of the split: it declares every kind, so it is refused without one.

    The tenant on the queued message is the one the **adapter** derived from the forwarded
    credential, never anything in the body — the request model carries no tenant at all. The write
    also joins the scope the adapter opened, which is what the in-process tests measure directly.
    """
    await harness.configure_email(True)
    ctx = await harness.context("a", "session", "admin")

    queued = await listener.post(
        "send_email", _mail("invitation"), service="orchestrator", behalf=ctx
    )
    assert queued.status_code == 200, queued.text
    assert [(m.sender, m.tenant_id) for m in harness.outbox()] == [("send_email", ctx.tenant_id)]
    rows = await harness.queued_email_rows()
    assert [(r["to_address"], r["template"]) for r in rows] == [("ana@example.test", "invitation")]

    refused = await listener.post("send_email", _mail("invitation"), service="orchestrator")
    assert refused.status_code == 403
    assert _code(refused) == "auth.credential_kind_not_accepted"
    assert len(harness.outbox()) == 1, "the refused call queued a message anyway"


async def test_a_template_from_the_other_subset_is_refused_by_the_request_model(
    listener: Listener, harness: RealObservabilityHarness
) -> None:
    """Over the wire the subsets are enforced by the models, before any handler runs.

    In process the same mistake is a type error, which nothing sees at run time; here it is 422
    ``request.validation``. ``password_reset`` is in **both** subsets and is accepted by both, which
    is why each sender is given the one template that is outside its own rather than "the other
    subset's".
    """
    await harness.configure_email(True)
    ctx = await harness.context("a", "session", "admin")

    on_tenanted = await listener.post(
        "send_email", _mail("verify_email"), service="orchestrator", behalf=ctx
    )
    on_untenanted = await listener.post(
        "send_untenanted_email", _mail("invitation"), service="auth"
    )
    for refused in (on_tenanted, on_untenanted):
        assert refused.status_code == 422, refused.text
        assert _code(refused) == "request.validation"
    assert harness.outbox() == []

    both = await listener.post(
        "send_email", _mail("password_reset"), service="orchestrator", behalf=ctx
    )
    either = await listener.post("send_untenanted_email", _mail("password_reset"), service="auth")
    assert (both.status_code, either.status_code) == (200, 200), (both.text, either.text)
    assert [m.sender for m in harness.outbox()] == ["send_email", "send_untenanted_email"]


# --------------------------------------------------------------- telemetry_settings


async def test_telemetry_settings_answers_the_stored_row_and_refuses_a_forwarded_credential(
    listener: Listener, harness: RealObservabilityHarness
) -> None:
    """A service that cannot read the row in process learns whether and where to export
    (oaf-kernel#152). Off and unset until an operator turns it on, then exactly the stored row and
    the allow-list; and, declaring no credential kind, a call forwarding one is refused."""
    off = await listener.post("telemetry_settings", {}, service="orchestrator")
    assert off.status_code == 200, off.text
    assert off.json() == {
        "enabled": False,
        "endpoint": None,
        "protocol": None,
        "allowed_attributes": sorted(ALLOWED_ATTRIBUTES),
    }

    harness.su.execute(
        "UPDATE m13_observability.telemetry_settings "
        "SET enabled = true, endpoint = %s, protocol = %s",
        ("https://otel.example.test:4318", "http/protobuf"),
    )
    on = await listener.post("telemetry_settings", {}, service="orchestrator")
    assert on.status_code == 200, on.text
    assert on.json() == {
        "enabled": True,
        "endpoint": "https://otel.example.test:4318",
        "protocol": "http/protobuf",
        "allowed_attributes": sorted(ALLOWED_ATTRIBUTES),
    }

    ctx = await harness.context("a", "session", "admin")
    refused = await listener.post("telemetry_settings", {}, service="orchestrator", behalf=ctx)
    assert refused.status_code == 403, refused.text
    assert _code(refused) == "auth.credential_kind_not_accepted"


def test_a_host_access_card_has_its_own_line() -> None:
    """OpenAgenticFramework#55: a ``host_access`` card says a site came from the agent."""
    params = {"subject": "Feed wants mistral.ai"}
    assert summary_text("pending_action.notify.host_access", "en", params) == (
        "An agent wants to open a website it found itself: Feed wants mistral.ai"
    )
    assert summary_text("pending_action.notify.host_access", "es", params) == (
        "Un agente quiere abrir un sitio web que encontró por su cuenta: Feed wants mistral.ai"
    )
