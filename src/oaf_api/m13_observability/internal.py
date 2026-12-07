# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M13's internal listener: the audit and email operations other processes reach M13 through.

``/internal/m13/v1/...`` (ADR 0020; ruling R5). An in-process caller in ``oaf-api`` writes its entry
inside its own scoped transaction, so a change that rolls back leaves no entry. A caller in another
process — ``oaf-auth``, ``oaf-runner``, ``oaf-orchestrator``, ``oaf-triggers`` — has no such
transaction to join, so it uses these two operations with an idempotency key, which is why both are
declared mutating and deduplicated.

Implemented against the kernel's **declared** ``ObservabilityInternalV1``, so
``InternalListener.mount`` resolves each operation's request model, response model, caller set,
``mutating`` flag and credential kinds from the declaration. ``mount`` below takes the module and
major from ``contract_id`` rather than naming ``"m13"`` and ``1`` again, which keeps the served path
space following the declaration — the only drift that closes, since an operation added to the
contract would still be missing from the class below, which is what the walk over
``declared_operations`` in ``tests/m13/test_internal.py`` is for. No probe contract and no local
copy of the contract's shape: that is what hid the missing declaration for two tickets
(oaf-api#103).

**The operations differ in scope, and everything else follows from that.** Two of the six declare
credential kinds — ``record_audit`` and ``send_email`` — and four declare none.

``record_audit`` declares six credential kinds, so the adapter admits the forwarded credential,
resolves it through M01 and binds the result; this module reads that context and hands it to the
module's own writer. The entry must then **match its call** — the writer refuses an entry whose
tenant is not the derived tenant (``audit.tenant_mismatch``) or whose ``source`` and ``actor`` are
not the context's (``audit.context_mismatch``, ruling R5). Those checks live in
``PostgresAuditLog.record_audit`` and are deliberately not restated here: one implementation, used
by the in-process callers and this listener alike, is the only way the two paths cannot drift apart.

``record_installation_audit`` declares no credential kind, so the adapter refuses a call that
forwards one and runs the handler on a ``no_tenant_transaction``. It is passed ``None`` rather
than a context, which is what makes the module attribute the row to the system: maintenance has no
actor to borrow. The entry's actor is **normalised rather than rejected** — its kind becomes
``system`` and the source becomes ``system``, while its **id is kept and is caller-supplied**, so
that id names which job claims to have written the row and is not an authenticated identity. Both
halves are overridden
while the actor's id is kept to name which job wrote the row.
"""

from collections.abc import Sequence
from typing import Literal, Protocol

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m13_observability import (
    AuditLog,
    Email,
    EmailDeliveryQuery,
    EmailDeliveryState,
    NotifyPendingActionRequest,
    ObservabilityInternalV1,
    RecordAudit,
    Recorded,
    RecordInstallationAudit,
    SendEmail,
    SendResult,
    SendUntenantedEmail,
    Telemetry,
    TelemetrySettingsQuery,
    TelemetrySettingsState,
)
from oaf_kernel.db.scope import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.internal.contract import contract_id

from oaf_api.internal_app import InternalListener

__all__ = ["ObservabilityInternal", "mount"]


class PendingActionNotifier(Protocol):
    """M13's in-process ``notify_pending_action`` (``notify.Notifications``)."""

    async def notify_pending_action(
        self,
        ctx: TenantContext,
        pending_action_id: str,
        recipient_user_ids: Sequence[str],
        summary_key: str,
        summary_params: dict[str, str],
    ) -> None: ...


class ObservabilityInternal:
    """``ObservabilityInternalV1`` over the audit log this process already holds.

    A thin adapter by intent: each operation is one call into ``AuditLog``, with the scope decided
    by the declaration rather than by anything here. Neither operation opens a transaction — the
    adapter opens one around the handler for deduplication, and the writer joins it when it is
    there.
    """

    def __init__(
        self,
        *,
        audit: AuditLog,
        email: Email,
        telemetry: Telemetry,
        notifications: PendingActionNotifier | None = None,
    ) -> None:
        self._audit = audit
        self._email = email
        self._telemetry = telemetry
        self._notifications = notifications

    async def record_audit(self, request: RecordAudit) -> Recorded:
        """One tenant entry, under the credential the caller forwarded.

        The context comes from the call rather than from the entry, and the writer refuses any
        entry that disagrees with it, so a caller cannot file a row against another tenant or
        attribute one to another actor.
        """
        _require_scope(request.entry, "tenant")
        await self._audit.record_audit(_calling_context(), request.entry)
        return Recorded()

    async def record_installation_audit(self, request: RecordInstallationAudit) -> Recorded:
        """One installation entry, attributed to the system.

        ``None`` is passed deliberately and not read from the call: this operation declares no
        credential kind, so the adapter has already refused anything that forwarded one, and the
        ``None`` is what makes the module override the source and the actor's kind rather than
        trusting what the entry names.
        """
        _require_scope(request.entry, "installation")
        await self._audit.record_installation_audit(None, request.entry)
        return Recorded()

    async def email_delivery_configured(self, request: EmailDeliveryQuery) -> EmailDeliveryState:
        """Whether mail can be sent at all, so a caller with nothing to send through can show a
        copyable link instead.

        It declares no credential kind, because it reads the installation's one delivery row and
        takes no tenant: there is nothing to pair a credential hash with. The request model has no
        fields — one request model per operation is what the declaration resolves — and the bare
        ``bool`` the in-process Protocol answers with becomes ``EmailDeliveryState`` on the wire.
        """
        return EmailDeliveryState(configured=await self._email.email_delivery_configured())

    async def send_email(self, request: SendEmail) -> SendResult:
        """One tenant-scoped message, under the credential the caller forwarded.

        The context comes from the call and not from the request, which is why the request model
        carries no tenant: the adapter resolved the forwarded credential, opened the scope and
        published the connection, and the module's sender joins that transaction rather than
        opening a second one beside it.
        """
        return await self._email.send_email(
            _calling_context(),
            request.template,
            request.to,
            request.language,
            request.params,
        )

    async def send_untenanted_email(self, request: SendUntenantedEmail) -> SendResult:
        """One message on a path that forwards no credential: verification and self-service reset.

        No context is read, and that is the operation rather than an omission — it declares no
        credential kind, so the adapter has already refused anything that forwarded one and has
        opened a ``no_tenant_transaction``. ``oaf-auth`` is its only caller.
        """
        return await self._email.send_untenanted_email(
            request.template,
            request.to,
            request.language,
            request.params,
        )

    async def telemetry_settings(self, request: TelemetrySettingsQuery) -> TelemetrySettingsState:
        """Whether and where a service exports OpenTelemetry, read once at its start by a service
        that cannot read the row in process (``oaf-orchestrator``, ``oaf-runner``,
        ``oaf-triggers``; oaf-kernel#152).

        It declares no credential kind: the answer is the installation's ``telemetry_settings``
        singleton, read before any request exists. It is the in-process ``telemetry_settings``
        answer validated into the wire model, so the two paths cannot drift apart, and the model
        forbids extra keys, so nothing beyond the four declared ones can ride along.
        """
        return TelemetrySettingsState.model_validate(await self._telemetry.telemetry_settings())

    async def notify_pending_action(self, request: NotifyPendingActionRequest) -> Recorded:
        """A pending action to its recipients, from the orchestrator under the ``run`` that owns
        it (oaf-kernel#231). The declaration admits caller ``orchestrator`` and kind ``run`` only,
        and deduplicates on the idempotency key; the owner check is M1's, at each link's mint
        (``notify.Notifications.notify_pending_action``), so another run is ``auth.forbidden``
        with nothing sent. Without the module wired the call answers 503 rather than dropping
        the action silently."""
        if self._notifications is None:
            raise ApiError("platform.unavailable", status=503)
        await self._notifications.notify_pending_action(
            _calling_context(),
            request.pending_action_id,
            request.recipients,
            request.summary_key,
            request.summary_params,
        )
        return Recorded()


def _require_scope(entry: AuditEntry, expected: Literal["tenant", "installation"]) -> None:
    """Refuse an entry whose own ``scope`` disagrees with the operation it was sent to.

    **Measured before it was written** (oaf-api#148 review): a ``scope="tenant"`` entry carrying a
    tenant id, sent to ``record_installation_audit`` by an allowed service with no credential, was
    answered **200** and recorded in the **operator** stream with its tenant silently dropped. The
    writer takes the table from the operation and never reads ``scope``, and the installation table
    has no tenant column, so nothing downstream could notice.

    The reverse direction was already closed for a different reason — an installation entry has
    ``tenant_id=None``, which fails ``record_audit``'s tenant match — and is asserted here anyway,
    so the pair is closed symmetrically rather than by a coincidence a later change could remove.

    ``request.validation`` and not an ``audit.*`` code, deliberately:
    ``record_installation_audit`` declares ``errors=()``, so a domain refusal from it would be an
    error the contract does not declare. A scope that contradicts the operation is a malformed
    request rather than a domain outcome, and M13 already answers that shape the same way:
    ``usage.py`` raises ``request.validation`` with a named ``field`` for a query it cannot group
    by. That site is named because a reader of this file alone cannot see it, and without it the
    sentence is unsupported.

    **This is the listener's fence, in front of the invariant.** The shared writer now refuses the
    same mismatch with ``audit.scope_mismatch`` (oaf-api#156), which is what the in-process callers
    reach. This check stays because it answers earlier and names the field; it is not what the
    writer's tests rely on.
    """
    if entry.scope != expected:
        raise ApiError(
            "request.validation",
            status=400,
            details={"field": "entry.scope", "expected": expected},
        )


def _calling_context() -> TenantContext:
    """The context the adapter resolved for this call.

    ``record_audit`` declares credential kinds, so the adapter binds a context before the handler
    runs and this is always set in service. Unset means the module was reached outside the listener,
    where there is no credential to attribute a row to — so it fails closed rather than writing an
    entry whose actor nobody vouched for.
    """
    ctx = current_tenant_context.get()
    if ctx is None:  # pragma: no cover - the adapter binds this before a handler runs
        raise ApiError("platform.internal", status=500)
    return ctx


def mount(
    listener: InternalListener,
    *,
    audit: AuditLog,
    email: Email,
    telemetry: Telemetry,
    notifications: PendingActionNotifier | None = None,
) -> None:
    """Serve ``ObservabilityInternalV1`` on an internal app's listener.

    ``InternalListener.mount`` binds the idempotency schema, so all four mutating operations here —
    the audit pair and the two senders — are deduplicated without this call site remembering to ask
    for it. ``email_delivery_configured`` and ``telemetry_settings`` are the two that read rather
    than write.
    """
    identity = contract_id(ObservabilityInternalV1)
    listener.mount(
        identity.module,
        identity.major,
        ObservabilityInternal(
            audit=audit, email=email, telemetry=telemetry, notifications=notifications
        ),
        ObservabilityInternalV1,
    )
